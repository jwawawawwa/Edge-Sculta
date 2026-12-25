//! High-cohesion dispatcher (`validate`, `build`, `inspect`, `dfm`, `reference`) for EdgeAgentsTools.

use crate::budget::enforce_stdout_budget;
use crate::progress::ProgressReporter;
use crate::request::{ActionKind, DfmMode, ReferenceKind, ToolRequest};
use crate::sandbox::{
    configure_sandboxed_scene, read_bounded_file, resolve_input_dir, resolve_input_file,
    resolve_output_dir, write_output_artifact, ArtifactMeta,
};
use crate::sha256::sha256_prefixed;
use crate::{MAX_INPUT_BYTES, SCHEMA_VERSION, TOOL_ID, TOOL_VERSION};
use sculta_cad::{
    apply_param_overrides, audit_cnc_scene, compute_iso_fit, diff_params, extract_params,
    import_step_bytes, inspect_step_bytes, list_metric_fasteners, lookup_metric_fastener,
    probe_scene_surface, verify_anchors, CncCheckStatus, CncMachine, CncMaterial, CncOptions,
    ParamSchema, StepDocumentSummary,
};
use sculta_core::import::import_mesh_bytes;
use sculta_core::invariants::{LintOptions, LintProfile, MeshInvariants};
use sculta_core::{Scene, Unit};
use sculta_lang::{
    eval_script_with_unit_typed, spec_topic, Dialect, LangError, SPEC_COMPACT, SPEC_PIPE,
    SPEC_PIPE_GBNF,
};
use sculta_print::{
    default_material_for_printer, get_material, get_printer, list_heat_inserts, list_materials,
    list_printers, parse_tech, CompactDfmIssue, DfmOptions, Export3mfOptions, LoadedGeometry,
    LoadedInput, UnitMode, DEFAULT_PRINTER_ID,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct ActionError {
    pub code: &'static str,
    pub message: String,
    pub issues: Vec<Value>,
}

impl ActionError {
    pub fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            issues: Vec::new(),
        }
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct PartSummary {
    name: String,
    verts: usize,
    faces: usize,
    tris: usize,
    watertight: bool,
    consistent_winding: bool,
    non_manifold_edges: usize,
    non_manifold_verts: usize,
    boundary_edges: usize,
    genus: i64,
    components: usize,
    volume: f64,
    surface_area: f64,
    bbox_min: [f64; 3],
    bbox_max: [f64; 3],
    size: [f64; 3],
    tags: BTreeMap<String, usize>,
}

impl PartSummary {
    fn from_inv(name: String, inv: &MeshInvariants) -> Self {
        Self {
            name,
            verts: inv.verts,
            faces: inv.faces,
            tris: inv.tris,
            watertight: inv.watertight,
            consistent_winding: inv.consistent_winding,
            non_manifold_edges: inv.non_manifold_edges,
            non_manifold_verts: inv.non_manifold_verts,
            boundary_edges: inv.boundary_edges,
            genus: inv.genus,
            components: inv.components,
            volume: round6(inv.volume),
            surface_area: round6(inv.surface_area),
            bbox_min: round_vec3(inv.bbox_min),
            bbox_max: round_vec3(inv.bbox_max),
            size: round_vec3(inv.size),
            tags: inv.tags.clone(),
        }
    }
}

struct LoadedModel {
    scene: Scene,
    source_kind: String,
    source_label: String,
    input_sha256: String,
    mesh_unit: Option<Unit>,
    script_text: Option<String>,
    param_schema: Option<ParamSchema>,
    step_summary: Option<StepDocumentSummary>,
    eval_notes: Vec<String>,
    eval_warnings: Vec<String>,
    timings: Vec<(String, f64)>,
    part_hashes: BTreeMap<String, String>,
    cache_summary: Option<Value>,
}

fn round6(v: f64) -> f64 {
    if !v.is_finite() {
        return 0.0;
    }
    let r = (v * 1_000_000.0).round() / 1_000_000.0;
    if r == 0.0 { 0.0 } else { r }
}

fn round_vec3(v: [f64; 3]) -> [f64; 3] {
    [round6(v[0]), round6(v[1]), round6(v[2])]
}

pub fn dispatch(req: &ToolRequest, progress: &ProgressReporter) -> Result<Value, ActionError> {
    match req.action {
        ActionKind::Validate => run_validate(req, progress),
        ActionKind::Build => run_build(req, progress),
        ActionKind::Inspect => run_inspect(req, progress),
        ActionKind::Dfm => run_dfm(req, progress),
        ActionKind::Reference => run_reference(req, progress),
    }
}

fn parse_optional_unit(unit_opt: Option<&str>) -> Result<Option<Unit>, ActionError> {
    match unit_opt {
        None => Ok(None),
        Some(raw) if raw.eq_ignore_ascii_case("auto") => Ok(None),
        Some(raw) => Unit::parse(raw)
            .map(Some)
            .map_err(|e| ActionError::new("INVALID_UNIT", e)),
    }
}

fn load_model_from_request(
    req: &ToolRequest,
    strict_manifold: bool,
    progress: &ProgressReporter,
) -> Result<LoadedModel, ActionError> {
    let (input_dir, strict_sandbox) = resolve_input_dir();
    let unit_opt = parse_optional_unit(req.unit.as_deref())?;

    if let Some(ref code) = req.code {
        progress.emit("parse", 15, "Parsing inline modeling script");
        return evaluate_script_sandboxed(
            code,
            &req.dialect,
            unit_opt,
            strict_manifold,
            &req.params,
            req.enforce_bounds,
            &input_dir,
            strict_sandbox,
            "inline",
            req.action == ActionKind::Validate,
            req.prev_glb.as_deref(),
            &req.prev_hashes,
            progress,
        );
    }

    progress.emit("load", 10, "Resolving staged input file");
    let path = resolve_input_file(req.input_file.as_deref(), &input_dir, strict_sandbox)
        .map_err(|e| ActionError::new("INPUT_ERROR", e))?;
    let bytes = read_bounded_file(&path, MAX_INPUT_BYTES)
        .map_err(|e| ActionError::new("INPUT_LIMIT", e))?;
    let input_sha256 = sha256_prefixed(&bytes);
    let label = path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("part")
        .to_string();
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if req.action == ActionKind::Validate && ext != "sculta" {
        return Err(ActionError::new(
            "INVALID_SCRIPT",
            "validate expects code or a staged .sculta script",
        ));
    }
    match ext.as_str() {
        "sculta" => {
            let src = std::str::from_utf8(&bytes)
                .map_err(|e| ActionError::new("INVALID_SCRIPT", format!("non-UTF8 script: {e}")))?;
            progress.emit("parse", 20, "Evaluating .sculta script");
            evaluate_script_sandboxed(
                src,
                &req.dialect,
                unit_opt,
                strict_manifold,
                &req.params,
                req.enforce_bounds,
                &input_dir,
                strict_sandbox,
                &label,
                req.action == ActionKind::Validate,
                req.prev_glb.as_deref(),
                &req.prev_hashes,
                progress,
            )
        }
        "step" | "stp" => {
            progress.emit("parse", 25, "Importing STEP B-Rep geometry");
            let imported = import_step_bytes(&bytes)
                .map_err(|e| ActionError::new("STEP_IMPORT_FAILED", e.to_string()))?;
            let mut scene = imported.scene;
            scene.allow_fs_import = false;
            if let Some(u) = unit_opt {
                scene.set_unit(u);
            }
            let mesh_unit = Some(scene.unit);
            Ok(LoadedModel {
                scene,
                source_kind: "step".into(),
                source_label: label,
                input_sha256,
                mesh_unit,
                script_text: None,
                param_schema: None,
                step_summary: Some(imported.summary),
                eval_notes: Vec::new(),
                eval_warnings: Vec::new(),
                timings: Vec::new(),
                part_hashes: BTreeMap::new(),
                cache_summary: None,
            })
        }
        "glb" | "obj" | "stl" => {
            progress.emit("parse", 25, &format!("Importing .{ext} mesh"));
            let mut scene = Scene::new();
            scene.allow_fs_import = false;
            scene.strict_manifold = false;
            if let Some(u) = unit_opt {
                scene.set_unit(u);
            }
            if ext == "glb" {
                match sculta_core::import::read_glb_parts(&bytes, None) {
                    Ok(parts) if !parts.is_empty() => {
                        let scale = 1.0 / scene.unit.meters_per_unit();
                        for (part_name, mut mesh) in parts {
                            if (scale - 1.0).abs() > 1e-12 {
                                mesh.scale(sculta_core::math::Vec3::new(scale, scale, scale));
                            }
                            scene
                                .set_part(part_name, mesh)
                                .map_err(|e| ActionError::new("IMPORT_FAILED", e.to_string()))?;
                        }
                    }
                    _ => {
                        let mut mesh = import_mesh_bytes(&bytes, &ext)
                            .map_err(|e| ActionError::new("IMPORT_FAILED", e))?;
                        let scale = 1.0 / scene.unit.meters_per_unit();
                        if (scale - 1.0).abs() > 1e-12 {
                            mesh.scale(sculta_core::math::Vec3::new(scale, scale, scale));
                        }
                        scene
                            .set_part(label.clone(), mesh)
                            .map_err(|e| ActionError::new("IMPORT_FAILED", e.to_string()))?;
                    }
                }
            } else {
                let mesh = import_mesh_bytes(&bytes, &ext)
                    .map_err(|e| ActionError::new("IMPORT_FAILED", e))?;
                scene
                    .set_part(label.clone(), mesh)
                    .map_err(|e| ActionError::new("IMPORT_FAILED", e.to_string()))?;
            }
            let mesh_unit = if ext == "glb" {
                Some(Unit::Meter)
            } else {
                unit_opt
            };
            Ok(LoadedModel {
                scene,
                source_kind: ext,
                source_label: label,
                input_sha256,
                mesh_unit,
                script_text: None,
                param_schema: None,
                step_summary: None,
                eval_notes: Vec::new(),
                eval_warnings: Vec::new(),
                timings: Vec::new(),
                part_hashes: BTreeMap::new(),
                cache_summary: None,
            })
        }
        other => Err(ActionError::new(
            "UNSUPPORTED_INPUT",
            format!(
                "unsupported input extension '.{other}' (supported: .sculta, .step, .stp, .glb, .obj, .stl)"
            ),
        )),
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "Internal helper bundling sandboxed script execution options"
)]
fn evaluate_script_sandboxed(
    src: &str,
    dialect_str: &str,
    unit_opt: Option<Unit>,
    strict_manifold: bool,
    params: &BTreeMap<String, f64>,
    enforce_bounds: bool,
    input_dir: &Path,
    strict_sandbox: bool,
    label: &str,
    validate: bool,
    prev_glb: Option<&str>,
    prev_hashes: &BTreeMap<String, String>,
    progress: &ProgressReporter,
) -> Result<LoadedModel, ActionError> {
    let dialect = Dialect::parse_name(dialect_str)
        .map_err(|e| ActionError::new("INVALID_DIALECT", e))?;

    let (effective_src, param_schema) = if dialect == Dialect::Pipe {
        if params.is_empty() {
            (src.to_string(), Some(extract_params(src)))
        } else {
            let (updated_schema, rewritten) = apply_param_overrides(src, params, enforce_bounds)
                .map_err(|e| ActionError::new("PARAM_OVERRIDE_FAILED", e.to_string()))?;
            (rewritten, Some(updated_schema))
        }
    } else {
        (src.to_string(), None)
    };

    let input_sha256 = sha256_prefixed(effective_src.as_bytes());
    let mut scene = Scene::new();
    scene.strict_manifold = strict_manifold;
    scene.enable_op_cache(64 * 1024 * 1024);
    configure_sandboxed_scene(&mut scene, &effective_src, input_dir)
        .map_err(|e| ActionError::new("SANDBOX_ERROR", e))?;

    let mut reused_names: BTreeSet<String> = BTreeSet::new();
    let (eval_src, plan_hashes) = if dialect == Dialect::Pipe {
        let (chunks, plan) =
            crate::part_cache::analyze_script(&effective_src, unit_opt.map(|u| u.symbol()));
        let mut script_to_eval = effective_src.clone();
        if let Some(prev_glb_ref) = prev_glb {
            if !prev_hashes.is_empty() && !plan.eligible_reuse.is_empty() {
                let candidates: BTreeSet<String> = plan
                    .eligible_reuse
                    .iter()
                    .filter(|name| {
                        let cur = plan.hashes.get(*name);
                        let prev = prev_hashes.get(*name);
                        matches!((cur, prev), (Some(c), Some(p)) if !c.is_empty() && c == p)
                    })
                    .cloned()
                    .collect();
                if !candidates.is_empty() {
                    if let Ok(path) = resolve_input_file(Some(prev_glb_ref), input_dir, strict_sandbox)
                    {
                        if let Ok(bytes) = read_bounded_file(&path, MAX_INPUT_BYTES) {
                            if let Ok(parts) = sculta_core::import::read_glb_parts(&bytes, None) {
                                let target_unit = unit_opt
                                    .or_else(|| {
                                        plan.detected_unit
                                            .as_deref()
                                            .and_then(|u| Unit::parse(u).ok())
                                    })
                                    .unwrap_or(Unit::Meter);
                                let scale = 1.0 / target_unit.meters_per_unit();
                                for (part_name, mut mesh) in parts {
                                    if candidates.contains(&part_name) {
                                        if (scale - 1.0).abs() > 1e-12 {
                                            mesh.scale(sculta_core::math::Vec3::new(
                                                scale, scale, scale,
                                            ));
                                        }
                                        if scene.set_part(part_name.clone(), mesh).is_ok() {
                                            reused_names.insert(part_name);
                                        }
                                    }
                                }
                                if !reused_names.is_empty() {
                                    let rewritten = crate::part_cache::rewrite_for_reuse(
                                        &chunks,
                                        &plan,
                                        &reused_names,
                                    );
                                    script_to_eval = rewritten.script;
                                }
                            }
                        }
                    }
                }
            }
        }
        (script_to_eval, plan.hashes)
    } else {
        (effective_src.clone(), BTreeMap::new())
    };

    progress.emit("eval", 35, "Executing Sculta geometry kernel");
    let mut timings = Vec::new();
    let mut warnings = Vec::new();
    let obs = if dialect == Dialect::Pipe && validate {
        if let Some(unit) = unit_opt {
            scene.unit = unit;
        }
        let report = sculta_lang::pipeline::eval_pipe_report(&mut scene, &eval_src, true);
        if !report.issues.is_empty() {
            let code = if report.invariant_failed {
                "INVARIANT_VIOLATION"
            } else {
                "EVAL_FAILED"
            };
            return Err(diagnostic_error(code, &eval_src, report.issues));
        }
        warnings = report.warnings;
        timings = report.timings;
        scene.observe(0.0, None)
    } else {
        eval_script_with_unit_typed(&mut scene, dialect, &eval_src, unit_opt).map_err(|err| {
            let code = match err {
                LangError::InvariantViolation { .. } => "INVARIANT_VIOLATION",
                LangError::Message(_) => "EVAL_FAILED",
            };
            if dialect == Dialect::Pipe {
                if let Some(unit) = unit_opt {
                    scene.unit = unit;
                }
                let report = sculta_lang::pipeline::eval_pipe_report(&mut scene, &eval_src, false);
                if !report.issues.is_empty() {
                    return diagnostic_error(code, &eval_src, report.issues);
                }
            }
            ActionError::new(code, err.to_string())
        })?
    };
    warnings.extend(obs.warnings);

    if scene.part_names().is_empty() {
        return Err(ActionError::new(
            "EMPTY_SCENE",
            "script produced zero named parts",
        ));
    }

    let part_hashes: BTreeMap<String, String> = plan_hashes
        .into_iter()
        .filter(|(k, _)| scene.has_part(k))
        .collect();
    let cache_summary = if prev_glb.is_some() {
        let live_names = scene.part_names();
        let reused: Vec<String> = live_names
            .iter()
            .filter(|n| reused_names.contains(*n))
            .cloned()
            .collect();
        let rebuilt: Vec<String> = live_names
            .iter()
            .filter(|n| !reused_names.contains(*n))
            .cloned()
            .collect();
        Some(json!({
            "reused": reused,
            "rebuilt": rebuilt,
            "hitCount": reused.len(),
            "missCount": rebuilt.len(),
        }))
    } else {
        None
    };

    let eval_notes: Vec<String> = obs
        .text
        .lines()
        .filter_map(|line| line.strip_prefix("query: ").map(ToOwned::to_owned))
        .collect();
    let mesh_unit = Some(scene.unit);
    Ok(LoadedModel {
        scene,
        source_kind: "sculta".into(),
        source_label: label.to_string(),
        input_sha256,
        mesh_unit,
        script_text: Some(effective_src),
        param_schema,
        step_summary: None,
        eval_notes,
        eval_warnings: warnings,
        timings,
        part_hashes,
        cache_summary,
    })
}

fn collect_part_summaries(scene: &Scene, part_filter: Option<&str>) -> Result<Vec<PartSummary>, ActionError> {
    let invs = scene.invariants_map();
    if let Some(target) = part_filter {
        let inv = invs
            .get(target)
            .ok_or_else(|| ActionError::new("PART_NOT_FOUND", format!("unknown part '{target}'")))?;
        return Ok(vec![PartSummary::from_inv(target.to_string(), inv)]);
    }
    Ok(invs
        .into_iter()
        .map(|(name, inv)| PartSummary::from_inv(name, &inv))
        .collect())
}

fn export_scene_outputs(
    scene: &Scene,
    outputs: &[String],
    out_dir: &Path,
    export_whole_scene: bool,
    part_opt: Option<&str>,
    view: &str,
    size: usize,
) -> Result<Vec<ArtifactMeta>, ActionError> {
    let mut metas = Vec::with_capacity(outputs.len());
    for filename in outputs {
        let ext = Path::new(filename)
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();
        if ext == "blend" {
            return Err(ActionError::new(
                "UNSUPPORTED_FORMAT",
                "'.blend' export requires a host Blender binary and is disabled in zero-trust scratch containers (supported: .glb, .step, .stp, .3mf, .stl, .obj, .png, .svg)",
            ));
        }

        let bytes = match ext.as_str() {
            "png" => {
                if export_whole_scene {
                    scene.render_preview_scene_view_bytes(size, view)
                } else {
                    scene.render_preview_view_bytes(part_opt, size, view)
                }
                .map_err(|e| ActionError::new("RENDER_FAILED", e.to_string()))?
            }
            "svg" => {
                if export_whole_scene {
                    scene
                        .export_blueprint_svg_scene_string()
                        .map(String::into_bytes)
                        .map_err(|e| ActionError::new("EXPORT_FAILED", e.to_string()))?
                } else {
                    let mesh = scene
                        .merged_mesh(part_opt)
                        .map_err(|e| ActionError::new("EXPORT_FAILED", e.to_string()))?;
                    let title = part_opt
                        .or_else(|| scene.last_part_name())
                        .unwrap_or("sculta_part");
                    sculta_core::render::render_blueprint_svg_string_with_unit(
                        &mesh, title, scene.unit,
                    )
                    .map(String::into_bytes)
                    .map_err(|e| ActionError::new("EXPORT_FAILED", e))?
                }
            }
            "glb" => {
                if export_whole_scene {
                    scene.export_scene_glb_bytes(true)
                } else {
                    scene.export_part_glb_bytes(part_opt)
                }
                .map_err(|e| ActionError::new("EXPORT_FAILED", e.to_string()))?
            }
            "step" | "stp" | "3mf" | "stl" | "obj" => {
                if export_whole_scene {
                    scene
                        .export_scene_bytes(&ext)
                        .map_err(|e| ActionError::new("EXPORT_FAILED", e.to_string()))?
                } else {
                    let mesh = scene
                        .merged_mesh(part_opt)
                        .map_err(|e| ActionError::new("EXPORT_FAILED", e.to_string()))?;
                    scene
                        .export_mesh_bytes(&mesh, &ext)
                        .map_err(|e| ActionError::new("EXPORT_FAILED", e))?
                }
            }
            other => {
                return Err(ActionError::new(
                    "UNSUPPORTED_FORMAT",
                    format!(
                        "unsupported output extension '.{other}' for '{filename}' (supported: .glb, .step, .stp, .3mf, .stl, .obj, .png, .svg)"
                    ),
                ));
            }
        };

        let meta = write_output_artifact(out_dir, filename, &ext, &bytes)
            .map_err(|e| ActionError::new("ARTIFACT_WRITE_FAILED", e))?;
        metas.push(meta);
    }
    Ok(metas)
}

fn build_lint_json(scene: &Scene, profile_opt: Option<&str>) -> Result<Value, ActionError> {
    let opts = match profile_opt {
        Some(p) => {
            let prof = LintProfile::parse(p)
                .map_err(|e| ActionError::new("INVALID_LINT_PROFILE", e))?;
            LintOptions::for_profile(prof)
        }
        None => LintOptions::default(),
    };
    let report = scene.lint(opts);
    serde_json::to_value(report).map_err(|e| ActionError::new("SERIALIZE_ERROR", e.to_string()))
}

fn run_build(req: &ToolRequest, progress: &ProgressReporter) -> Result<Value, ActionError> {
    let out_dir = resolve_output_dir(req.output_dir.as_deref())
        .map_err(|e| ActionError::new("OUTPUT_DIR_ERROR", e))?;

    let model = load_model_from_request(req, req.strict, progress)?;
    let part_names = model.scene.part_names();
    let export_whole_scene = req.scene.unwrap_or(req.part.is_none());

    progress.emit(
        "verify",
        60,
        &format!("Verified {} part(s) (strict={})", part_names.len(), req.strict),
    );
    let parts = collect_part_summaries(&model.scene, req.part.as_deref())?;

    let lint_val = if req.lint {
        progress.emit("lint", 70, "Running Layer A craftsmanship lint & contact graph");
        Some(build_lint_json(&model.scene, req.lint_profile.as_deref())?)
    } else {
        None
    };

    // Smart One-Shot Default: when out_dir is mounted and outputs is omitted, emit model.glb + preview.png.
    let mut target_outputs: Vec<String> = match (&req.outputs, &out_dir) {
        (Some(explicit), _) => explicit.clone(),
        (None, _) if !req.views.is_empty() => Vec::new(),
        (None, Some(_)) => vec!["model.glb".to_string(), "preview.png".to_string()],
        (None, None) => Vec::new(),
    };

    target_outputs.extend(req.views.iter().map(|v| format!("preview_{v}.png")));
    if req.emit_audit
        && (target_outputs.len() >= crate::MAX_OUTPUT_FILES
            || target_outputs
                .iter()
                .any(|s| matches!(s.as_str(), "audit.json" | "build_full.json")))
    {
        return Err(ActionError::new(
            "INVALID_REQUEST",
            "reserve a free output slot for the audit file",
        ));
    }
    let mut artifacts = Vec::new();
    if !target_outputs.is_empty() {
        let dir = out_dir.as_deref().ok_or_else(|| {
            ActionError::new(
                "OUTPUT_DIR_MISSING",
                "outputs requested but neither output_dir nor EDGETOOLS_OUTPUT_DIR is set",
            )
        })?;
        let mut preview_mesh = None;
        for (i, filename) in target_outputs.iter().enumerate() {
            let view = i
                .checked_sub(target_outputs.len() - req.views.len())
                .map_or(req.view.as_str(), |index| req.views[index].as_str());
            let ext = filename.rsplit('.').next().unwrap_or_default();
            let stage = if ext.eq_ignore_ascii_case("png") {
                "render"
            } else {
                "export"
            };
            progress.emit(
                stage,
                80 + (i * 19 / target_outputs.len()) as u8,
                &format!("{stage} {filename}"),
            );
            if ext.eq_ignore_ascii_case("png") {
                let png = if let Some(c) = req.camera.as_ref().filter(|_| view == "camera") {
                    let mesh = match &preview_mesh {
                        Some(m) => m,
                        None => {
                            let merged = if export_whole_scene {
                                model.scene.merged_scene_mesh()
                            } else {
                                model.scene.merged_mesh(req.part.as_deref())
                            };
                            preview_mesh.insert(
                                merged.map_err(|e| ActionError::new("RENDER_FAILED", e.to_string()))?,
                            )
                        }
                    };
                    let up = if c.pos[..2] == c.target[..2] {
                        [0., 1., 0.]
                    } else {
                        [0., 0., 1.]
                    };
                    sculta_core::render::render_camera_png_bytes(
                        mesh,
                        &sculta_core::render::Camera {
                            eye: c.pos,
                            target: c.target,
                            up: c.up.unwrap_or(up),
                            width: req.size,
                            height: req.size,
                            ortho_height: None,
                            fov_y_degrees: Some(c.fov),
                        },
                    )
                    .map_err(|e| ActionError::new("RENDER_FAILED", e))?
                } else if export_whole_scene {
                    // Use Scene's cached incremental preview pipeline (v0.5.0) instead of cloning/merging all parts.
                    model
                        .scene
                        .render_preview_scene_view_bytes(req.size, view)
                        .map_err(|e| ActionError::new("RENDER_FAILED", e.to_string()))?
                } else {
                    model
                        .scene
                        .render_preview_view_bytes(req.part.as_deref(), req.size, view)
                        .map_err(|e| ActionError::new("RENDER_FAILED", e.to_string()))?
                };
                artifacts.push(
                    write_output_artifact(dir, filename, "png", &png)
                        .map_err(|e| ActionError::new("ARTIFACT_WRITE_FAILED", e))?,
                );
                continue;
            }
            artifacts.extend(export_scene_outputs(
                &model.scene,
                std::slice::from_ref(filename),
                dir,
                export_whole_scene,
                req.part.as_deref(),
                view,
                req.size,
            )?);
        }
    }

    let mut payload = json!({
        "schemaVersion": SCHEMA_VERSION,
        "tool": TOOL_ID,
        "version": TOOL_VERSION,
        "action": "build",
        "status": "succeeded",
        "source": {
            "kind": model.source_kind,
            "inputSha256": model.input_sha256,
            "unit": model.scene.unit.symbol(),
            "strict": req.strict,
        },
        "partCount": parts.len(),
        "parts": if !req.emit_audit && parts.len() > 48 { Value::Null } else { json!(parts) },
        "artifacts": artifacts,
    });

    if let Some(obj) = payload.as_object_mut() {
        if !model.eval_notes.is_empty() {
            obj.insert("queries".into(), json!(model.eval_notes));
        }
        if !model.eval_warnings.is_empty() {
            obj.insert("warnings".into(), json!(model.eval_warnings));
        }
        if let Some(lint) = lint_val {
            obj.insert("lint".into(), lint);
        }
        if !req.params.is_empty() {
            if let Some(ref schema) = model.param_schema {
                let deltas = diff_params(schema, &req.params);
                obj.insert("paramDeltas".into(), json!(deltas));
            }
        }
        if let Some(ref summary) = model.step_summary {
            obj.insert("stepSummary".into(), json!(summary));
        }
        if !model.part_hashes.is_empty() && (req.emit_audit || parts.len() <= 48) {
            obj.insert("partHashes".into(), json!(model.part_hashes));
        }
        if let Some(ref cs) = model.cache_summary {
            obj.insert("cacheSummary".into(), cs.clone());
        }
    }

    add_health(&mut payload, &parts);
    if req.emit_audit {
        if let Some(ref dir) = out_dir {
            let audit_bytes = serde_json::to_vec(&payload)
                .map_err(|e| ActionError::new("SERIALIZE_ERROR", e.to_string()))?;
            let filename = if audit_bytes.len() > crate::STDOUT_BUDGET_BYTES { "build_full.json" } else { "audit.json" };
            let audit_meta = write_output_artifact(dir, filename, "json", &audit_bytes)
                .map_err(|e| ActionError::new("ARTIFACT_WRITE_FAILED", e))?;
            if let Some(arr) = payload.get_mut("artifacts").and_then(|v| v.as_array_mut()) {
                arr.push(json!(audit_meta));
            }
        }
    }

    progress.emit("done", 100, "Build complete");
    // audit.json or build_full.json already contains the full array if requested.
    let compact = parts.len() > 48;
    if compact {
        if let Some(obj) = payload.as_object_mut() {
            obj.remove("partHashes");
        }
        payload["parts"] = json!(parts
            .iter()
            .filter(|p| !p.watertight || p.non_manifold_edges > 0 || p.non_manifold_verts > 0 || !p.consistent_winding)
            .collect::<Vec<_>>());
        payload["partsMode"] = json!("issues");
    }
    let mut result = enforce_stdout_budget(payload, "build", None);
    if compact {
        result["budget"]["truncated"] = json!(true);
    }
    Ok(result)
}

fn run_inspect(req: &ToolRequest, progress: &ProgressReporter) -> Result<Value, ActionError> {
    let out_dir = resolve_output_dir(req.output_dir.as_deref())
        .map_err(|e| ActionError::new("OUTPUT_DIR_ERROR", e))?;

    // Fast path: if inspecting a raw STEP file without requesting mesh features/probe/outputs,
    // still import so we get unified invariants + STEP metadata, unless import fails -> return pure STEP summary.
    let (input_dir, strict_sandbox) = resolve_input_dir();
    let step_only_fallback = if req.code.is_none() {
        if let Ok(p) = resolve_input_file(req.input_file.as_deref(), &input_dir, strict_sandbox) {
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            if ext == "step" || ext == "stp" {
                read_bounded_file(&p, MAX_INPUT_BYTES).ok()
            } else {
                None
            }
        } else {
            None
        }
    } else {
        None
    };

    let model = match load_model_from_request(req, false, progress) {
        Ok(m) => m,
        Err(err) => {
            if let Some(raw_step) = step_only_fallback {
                if let Ok(summary) = inspect_step_bytes(&raw_step) {
                    progress.emit("done", 100, "STEP metadata inspected");
                    let payload = json!({
                        "schemaVersion": SCHEMA_VERSION,
                        "tool": TOOL_ID,
                        "version": TOOL_VERSION,
                        "action": "inspect",
                        "status": "succeeded",
                        "source": {
                            "kind": "step",
                            "inputSha256": sha256_prefixed(&raw_step),
                        },
                        "stepSummary": summary,
                        "tessellationError": err.message,
                        "artifacts": [],
                    });
                    return Ok(enforce_stdout_budget(
                        payload,
                        "inspect",
                        out_dir.as_deref(),
                    ));
                }
            }
            return Err(err);
        }
    };

    progress.emit("analyze", 55, "Computing topology invariants and CAD features");
    let parts = collect_part_summaries(&model.scene, req.part.as_deref())?;

    let mut features_map = BTreeMap::new();
    if req.include_features {
        let target_names: Vec<String> = match req.part.as_deref() {
            Some(p) => vec![p.to_string()],
            None => model.scene.part_names(),
        };
        for name in target_names {
            if let Ok((_, feat)) = model.scene.features(Some(&name)) {
                features_map.insert(name, feat.clone());
            }
        }
    }

    progress.emit("lint", 72, "Computing craftsmanship lint & assembly contacts");
    let lint_val = build_lint_json(&model.scene, req.lint_profile.as_deref())?;

    let probe_val = if let Some(pt) = req.probe_point {
        let hit = probe_scene_surface(&model.scene, pt, req.part.as_deref())
            .map_err(|e| ActionError::new("PROBE_FAILED", e.to_string()))?;
        Some(json!(hit))
    } else {
        None
    };

    let anchors_val = if !req.anchors.is_empty() {
        let res = verify_anchors(&model.scene, &req.anchors, 0.25, 5.0, 10.0);
        Some(json!(res))
    } else {
        None
    };

    let section_val = if let Some(z) = req.section_z {
        let pname = req
            .part
            .as_deref()
            .or_else(|| model.scene.last_part_name())
            .ok_or_else(|| ActionError::new("PART_NOT_FOUND", "no part available for section_z"))?;
        let sec = model
            .scene
            .section_z(pname, z)
            .map_err(|e| ActionError::new("SECTION_FAILED", e.to_string()))?;
        Some(json!(sec))
    } else {
        None
    };

    let clearance_val = if let Some(ref pair) = req.clearance_parts {
        let clr = model
            .scene
            .clearance(&pair[0], &pair[1])
            .map_err(|e| ActionError::new("CLEARANCE_FAILED", e.to_string()))?;
        Some(json!(clr))
    } else {
        None
    };

    // Inspect is strictly lazy on /outputs unless caller explicitly asks for outputs.
    let mut artifacts = Vec::new();
    if let Some(ref outs) = req.outputs {
        if !outs.is_empty() {
            let dir = out_dir.as_deref().ok_or_else(|| {
                ActionError::new(
                    "OUTPUT_DIR_MISSING",
                    "outputs requested but neither output_dir nor EDGETOOLS_OUTPUT_DIR is set",
                )
            })?;
            progress.emit("export", 85, &format!("Exporting {} artifact(s)", outs.len()));
            let export_whole_scene = req.scene.unwrap_or(req.part.is_none());
            artifacts = export_scene_outputs(
                &model.scene,
                outs,
                dir,
                export_whole_scene,
                req.part.as_deref(),
                &req.view,
                req.size,
            )?;
        }
    }

    let mut payload = json!({
        "schemaVersion": SCHEMA_VERSION,
        "tool": TOOL_ID,
        "version": TOOL_VERSION,
        "action": "inspect",
        "status": "succeeded",
        "source": {
            "kind": model.source_kind,
            "inputSha256": model.input_sha256,
            "unit": model.scene.unit.symbol(),
        },
        "partCount": parts.len(),
        "parts": parts,
        "lint": lint_val,
        "artifacts": artifacts,
    });

    if let Some(obj) = payload.as_object_mut() {
        if !features_map.is_empty() {
            obj.insert("features".into(), json!(features_map));
        }
        if let Some(ref summary) = model.step_summary {
            obj.insert("stepSummary".into(), json!(summary));
        }
        if let Some(ref schema) = model.param_schema {
            if !schema.params.is_empty() {
                obj.insert("params".into(), json!(schema));
            }
        }
        if let Some(probe) = probe_val {
            obj.insert("probe".into(), probe);
        }
        if let Some(anchors) = anchors_val {
            obj.insert("anchors".into(), anchors);
        }
        if let Some(section) = section_val {
            obj.insert("section".into(), section);
        }
        if let Some(clearance) = clearance_val {
            obj.insert("clearance".into(), clearance);
        }
        if !model.eval_warnings.is_empty() {
            obj.insert("warnings".into(), json!(model.eval_warnings));
        }
    }

    progress.emit("done", 100, "Inspect complete");
    Ok(enforce_stdout_budget(payload, "inspect", out_dir.as_deref()))
}

fn run_dfm(req: &ToolRequest, progress: &ProgressReporter) -> Result<Value, ActionError> {
    let out_dir = resolve_output_dir(req.output_dir.as_deref())
        .map_err(|e| ActionError::new("OUTPUT_DIR_ERROR", e))?;
    let model = load_model_from_request(req, false, progress)?;

    match req.dfm_mode {
        DfmMode::Print => run_dfm_print(req, model, out_dir.as_deref(), progress),
        DfmMode::Cnc => run_dfm_cnc(req, model, out_dir.as_deref(), progress),
    }
}

fn run_dfm_print(
    req: &ToolRequest,
    model: LoadedModel,
    out_dir: Option<&Path>,
    progress: &ProgressReporter,
) -> Result<Value, ActionError> {
    let printer_id = req.printer.as_deref().unwrap_or(DEFAULT_PRINTER_ID);
    let printer = get_printer(printer_id)
        .ok_or_else(|| ActionError::new("UNKNOWN_PRINTER", format!("unknown printer '{printer_id}'")))?;
    let material = match req.material.as_deref() {
        Some(mid) => get_material(mid)
            .ok_or_else(|| ActionError::new("UNKNOWN_MATERIAL", format!("unknown material '{mid}'")))?,
        None => default_material_for_printer(printer),
    };

    let unit_mode = match req.unit.as_deref() {
        Some(u) => UnitMode::parse(u).map_err(|e| ActionError::new("INVALID_UNIT", e.to_string()))?,
        None => UnitMode::Auto,
    };

    let loaded = LoadedInput {
        source_label: model.source_label.clone(),
        is_sculta_source: model.script_text.is_some(),
        mesh_unit: model.mesh_unit,
        geometry: LoadedGeometry::Scene(model.scene),
    };

    let unit_scale = loaded
        .resolve_units_and_scale(unit_mode, req.scale)
        .map_err(|e| ActionError::new("UNIT_SCALE_ERROR", e.to_string()))?;
    let loaded_mm = loaded
        .try_scaled_to_mm(unit_scale.scale_to_mm)
        .map_err(|e| ActionError::new("UNIT_SCALE_ERROR", e.to_string()))?;

    let dfm_opts = DfmOptions::default();
    let (final_input, report, orient_json) = if req.auto_orient {
        progress.emit("orient", 55, "Running 3D print auto-orientation & DFM audit");
        let (oriented, mut orient_res) = loaded_mm
            .auto_orient_mm(printer, material, &dfm_opts)
            .map_err(|e| ActionError::new("ORIENT_FAILED", e.to_string()))?;
        let top_candidates: Vec<_> = orient_res.candidates.drain(..).take(5).collect();
        let oj = json!({
            "rotatedFromInput": orient_res.rotated_from_input,
            "candidatesEvaluated": orient_res.candidates_evaluated,
            "best": orient_res.best,
            "topCandidates": top_candidates,
        });
        (oriented, orient_res.report, Some(oj))
    } else {
        progress.emit("audit", 60, "Running 9-check 3D printability DFM audit");
        let rep = loaded_mm.audit(printer, material, &dfm_opts);
        (loaded_mm, rep, None)
    };

    // Smart One-Shot Default for print DFM: dfm_heatmap.png when out_dir is mounted and outputs omitted.
    let target_outputs: Vec<String> = match (&req.outputs, out_dir) {
        (Some(explicit), _) => explicit.clone(),
        (None, Some(_)) => vec!["dfm_heatmap.png".to_string()],
        (None, None) => Vec::new(),
    };

    let mut artifacts = Vec::new();
    if !target_outputs.is_empty() {
        let dir = out_dir.ok_or_else(|| {
            ActionError::new(
                "OUTPUT_DIR_MISSING",
                "outputs requested but neither output_dir nor EDGETOOLS_OUTPUT_DIR is set",
            )
        })?;
        progress.emit(
            "export",
            82,
            &format!("Writing {} print DFM artifact(s)", target_outputs.len()),
        );
        for filename in &target_outputs {
            let ext = Path::new(filename)
                .extension()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_ascii_lowercase();
            let bytes = if ext == "png" {
                final_input
                    .render_heatmap_png(&report, req.size)
                    .map_err(|e| ActionError::new("HEATMAP_FAILED", e.to_string()))?
            } else {
                let opts_3mf = Export3mfOptions {
                    part_name: final_input.source_label.clone(),
                    scale_to_mm: 1.0,
                    ..Default::default()
                };
                final_input
                    .export_to_format_bytes(&ext, printer, material, &opts_3mf)
                    .map_err(|e| ActionError::new("EXPORT_FAILED", e.to_string()))?
            };
            let meta = write_output_artifact(dir, filename, &ext, &bytes)
                .map_err(|e| ActionError::new("ARTIFACT_WRITE_FAILED", e))?;
            artifacts.push(meta);
        }
    }

    let compact_issues: Vec<CompactDfmIssue> =
        report.issues.iter().map(CompactDfmIssue::from).collect();
    let mut payload = json!({
        "schemaVersion": SCHEMA_VERSION,
        "tool": TOOL_ID,
        "version": TOOL_VERSION,
        "action": "dfm",
        "mode": "print",
        "status": "succeeded",
        "source": {
            "kind": model.source_kind,
            "inputSha256": model.input_sha256,
        },
        "printable": report.printable,
        "printer": report.printer_id,
        "material": report.material_id,
        "partCount": final_input.part_count(),
        "unitScale": unit_scale,
        "checks": report.checks,
        "issues": compact_issues,
        "stats": report.stats,
        "artifacts": artifacts,
    });

    if let (Some(obj), Some(orient)) = (payload.as_object_mut(), orient_json) {
        obj.insert("orientation".into(), orient);
    }

    progress.emit("done", 100, "3D print DFM complete");
    Ok(enforce_stdout_budget(payload, "dfm", out_dir))
}

fn run_dfm_cnc(
    req: &ToolRequest,
    model: LoadedModel,
    out_dir: Option<&Path>,
    progress: &ProgressReporter,
) -> Result<Value, ActionError> {
    let mut opts = CncOptions::default();
    if let Some(ref m) = req.machine {
        opts.machine = CncMachine::parse(m)
            .map_err(|e| ActionError::new("INVALID_MACHINE", e.to_string()))?;
    }
    if let Some(ref mat) = req.material {
        opts.material = CncMaterial::parse(mat)
            .map_err(|e| ActionError::new("INVALID_MATERIAL", e.to_string()))?;
    }
    if let Some(r) = req.min_endmill_radius_mm {
        opts.min_endmill_radius_mm = r;
    }
    opts.scale_to_mm = req
        .scale
        .unwrap_or_else(|| model.scene.unit.meters_per_unit() * 1000.0);

    progress.emit("audit", 60, "Running 6-check subtractive CNC DFM audit");
    let reports = audit_cnc_scene(&model.scene, opts)
        .map_err(|e| ActionError::new("CNC_AUDIT_FAILED", e.to_string()))?;
    let machinable = reports.iter().all(|r| r.overall != CncCheckStatus::Fail);

    // CNC DFM is strictly lazy on /outputs unless caller explicitly lists outputs.
    let mut artifacts = Vec::new();
    if let Some(ref outs) = req.outputs {
        if !outs.is_empty() {
            let dir = out_dir.ok_or_else(|| {
                ActionError::new(
                    "OUTPUT_DIR_MISSING",
                    "outputs requested but neither output_dir nor EDGETOOLS_OUTPUT_DIR is set",
                )
            })?;
            progress.emit("export", 85, &format!("Exporting {} artifact(s)", outs.len()));
            artifacts = export_scene_outputs(
                &model.scene,
                outs,
                dir,
                req.scene.unwrap_or(true),
                req.part.as_deref(),
                &req.view,
                req.size,
            )?;
        }
    }

    let payload = json!({
        "schemaVersion": SCHEMA_VERSION,
        "tool": TOOL_ID,
        "version": TOOL_VERSION,
        "action": "dfm",
        "mode": "cnc",
        "status": "succeeded",
        "source": {
            "kind": model.source_kind,
            "inputSha256": model.input_sha256,
            "unit": model.scene.unit.symbol(),
            "scaleToMm": opts.scale_to_mm,
        },
        "machinable": machinable,
        "parts": reports,
        "artifacts": artifacts,
    });

    progress.emit("done", 100, "CNC DFM complete");
    Ok(enforce_stdout_budget(payload, "dfm", out_dir))
}

fn run_reference(req: &ToolRequest, progress: &ProgressReporter) -> Result<Value, ActionError> {
    progress.emit(
        "lookup",
        50,
        &format!("Resolving reference '{}'", req.reference_kind.as_str()),
    );

    let body = match req.reference_kind {
        ReferenceKind::SpecFull => {
            let mut text = String::from(SPEC_PIPE);
            for topic in ["deform", "curves", "uv", "remesh", "scene"] {
                text.push('\n');
                text.push_str(spec_topic(topic).map_err(|e| ActionError::new("UNKNOWN_TOPIC", e))?);
            }
            json!({"dialect":"pipe", "spec":text, "gbnf":SPEC_PIPE_GBNF})
        }
        ReferenceKind::Spec => {
            if let Some(ref topic) = req.topic {
                if topic.eq_ignore_ascii_case("gbnf") {
                    json!({
                        "topic": "gbnf",
                        "spec": SPEC_PIPE_GBNF,
                    })
                } else {
                    let text = spec_topic(topic)
                        .map_err(|e| ActionError::new("UNKNOWN_TOPIC", e))?;
                    json!({
                        "topic": topic.to_ascii_lowercase(),
                        "spec": text,
                    })
                }
            } else {
                let dialect = Dialect::parse_name(&req.dialect)
                    .map_err(|e| ActionError::new("INVALID_DIALECT", e))?;
                let text = match dialect {
                    Dialect::Pipe => SPEC_PIPE,
                    Dialect::Compact => SPEC_COMPACT,
                };
                json!({
                    "dialect": req.dialect,
                    "topics": ["deform", "curves", "uv", "remesh", "scene", "gbnf"],
                    "spec": text,
                })
            }
        }
        ReferenceKind::Printers => {
            let tech_filter = match req.tech.as_deref() {
                Some(t) => Some(
                    parse_tech(t)
                        .map_err(|e| ActionError::new("INVALID_TECH", e.to_string()))?,
                ),
                None => None,
            };
            let name_q = req.name.as_deref().map(str::to_ascii_lowercase);
            let items: Vec<Value> = list_printers(tech_filter)
                .into_iter()
                .filter(|p| {
                    name_q.as_deref().is_none_or(|q| {
                        p.id.to_ascii_lowercase().contains(q)
                            || p.name.to_ascii_lowercase().contains(q)
                            || p.manufacturer.to_ascii_lowercase().contains(q)
                    })
                })
                .map(|p| {
                    json!({
                        "id": p.id,
                        "name": p.name,
                        "manufacturer": p.manufacturer,
                        "tech": format!("{:?}", p.tech),
                        "buildVolumeMm": p.build_volume_mm,
                        "defaultNozzleMm": p.default_nozzle_mm,
                        "multiMaterialSlots": p.multi_material_slots,
                        "toolheads": p.toolheads,
                    })
                })
                .collect();
            json!({ "count": items.len(), "printers": items })
        }
        ReferenceKind::Materials => {
            let tech_filter = match req.tech.as_deref() {
                Some(t) => Some(
                    parse_tech(t)
                        .map_err(|e| ActionError::new("INVALID_TECH", e.to_string()))?,
                ),
                None => None,
            };
            let name_q = req.name.as_deref().map(str::to_ascii_lowercase);
            let items: Vec<Value> = list_materials(tech_filter)
                .into_iter()
                .filter(|m| {
                    name_q.as_deref().is_none_or(|q| {
                        m.id.to_ascii_lowercase().contains(q)
                            || m.name.to_ascii_lowercase().contains(q)
                    })
                })
                .map(|m| {
                    json!({
                        "id": m.id,
                        "name": m.name,
                        "tech": format!("{:?}", m.tech),
                        "maxOverhangDeg": m.max_overhang_deg,
                        "minWallMm": m.min_wall_mm,
                        "densityGCm3": m.density_g_cm3,
                    })
                })
                .collect();
            json!({ "count": items.len(), "materials": items })
        }
        ReferenceKind::HeatInserts => {
            let items = list_heat_inserts();
            json!({ "count": items.len(), "heatInserts": items })
        }
        ReferenceKind::IsoFit => {
            let nominal = req.nominal_mm.ok_or_else(|| {
                ActionError::new(
                    "MISSING_FIELD",
                    "iso_fit requires 'nominal_mm', 'hole' (e.g. 'H7'), and 'shaft' (e.g. 'g6')",
                )
            })?;
            let hole = req.hole.as_deref().ok_or_else(|| {
                ActionError::new("MISSING_FIELD", "iso_fit requires 'hole' (e.g. 'H7')")
            })?;
            let shaft = req.shaft.as_deref().ok_or_else(|| {
                ActionError::new("MISSING_FIELD", "iso_fit requires 'shaft' (e.g. 'g6')")
            })?;
            let fit = compute_iso_fit(nominal, hole, shaft)
                .map_err(|e| ActionError::new("INVALID_FIT", e.to_string()))?;
            json!({ "fit": fit })
        }
        ReferenceKind::Fastener => {
            if let Some(size) = req.fastener.as_deref().or(req.name.as_deref()) {
                if size.eq_ignore_ascii_case("all") {
                    let all = list_metric_fasteners();
                    json!({ "count": all.len(), "fasteners": all })
                } else {
                    let spec = lookup_metric_fastener(size)
                        .map_err(|e| ActionError::new("UNKNOWN_FASTENER", e.to_string()))?;
                    json!({ "fastener": spec })
                }
            } else {
                let all = list_metric_fasteners();
                json!({ "count": all.len(), "fasteners": all })
            }
        }
    };

    let mut payload = json!({
        "schemaVersion": SCHEMA_VERSION,
        "tool": TOOL_ID,
        "version": TOOL_VERSION,
        "action": "reference",
        "kind": req.reference_kind.as_str(),
        "status": "succeeded",
    });
    if let (Some(dst), Some(src_map)) = (payload.as_object_mut(), body.as_object()) {
        for (k, v) in src_map {
            dst.insert(k.clone(), v.clone());
        }
    }

    progress.emit("done", 100, "Reference lookup complete");
    // Reference never writes to /outputs.
    Ok(enforce_stdout_budget(payload, "reference", None))
}

fn diagnostic_error(code: &'static str, src: &str, issues: Vec<sculta_lang::pipeline::PipeIssue>) -> ActionError {
    let mut err = ActionError::new(code, issues[0].message.clone());
    let mut lines = src.lines().enumerate().peekable();
    for issue in issues {
        let msg = issue.message;
        let hint = if msg.contains("smooth") {
            "Use smooth(angle), without a face selector."
        } else if msg.contains("intersect") || msg.contains("manifold") {
            "Check profile winding, crossing edges, duplicate points and zero-thickness contacts."
        } else if msg.contains("unknown") || msg.contains("undefined") {
            "Check the name, definition order and reference(kind=spec_full)."
        } else {
            "Check arguments, punctuation and paired brackets. Use # for comments (// is floor division)."
        };
        while lines.peek().is_some_and(|(i, _)| *i + 1 < issue.line) {
            lines.next();
        }
        let line = lines.peek().map_or("", |(_, text)| *text);
        err.issues.push(json!({"line":issue.line,"col":issue.col,
            "message":msg.chars().take(240).collect::<String>(),
            "snippet":line.chars().skip(issue.col.saturating_sub(50)).take(120).collect::<String>(),
            "fixHint":hint}));
    }
    err
}

fn add_health(payload: &mut Value, parts: &[PartSummary]) {
    let Some(first) = parts.first() else {
        return;
    };
    let (mut lo, mut hi) = (first.bbox_min, first.bbox_max);
    let mut counts = BTreeMap::new();
    for p in parts {
        *counts.entry(p.genus).or_insert(0usize) += 1;
        for i in 0..3 {
            lo[i] = lo[i].min(p.bbox_min[i]);
            hi[i] = hi[i].max(p.bbox_max[i]);
        }
    }
    payload["bboxGlobal"] = json!({"min":lo,"max":hi});
    payload["genusCounts"] = json!(counts);
    payload["wtBad"] = json!(parts.iter().filter(|p| !p.watertight).count());
    payload["nmBad"] = json!(parts
        .iter()
        .filter(|p| p.non_manifold_edges > 0 || p.non_manifold_verts > 0 || !p.consistent_winding)
        .count());
}

fn run_validate(req: &ToolRequest, progress: &ProgressReporter) -> Result<Value, ActionError> {
    // Never resolve/create an output directory, even for dryRun + explicit outputs.
    let mut model = load_model_from_request(req, true, progress)?;
    let parts = collect_part_summaries(&model.scene, None)?;
    model.timings.sort_by(|a, b| b.1.total_cmp(&a.1));
    model.timings.retain(|(name, _)| model.scene.get_part(name).is_ok());
    model.timings.truncate(5);
    for (_, ms) in &mut model.timings {
        *ms = (*ms * 1000.0).round() / 1000.0;
    }
    let mut payload = json!({"schemaVersion":SCHEMA_VERSION,"tool":TOOL_ID,"version":TOOL_VERSION,
        "action":"validate","status":"succeeded","valid":true,"partCount":parts.len(),
        "genus":parts.iter().map(|p| (&p.name,p.genus)).collect::<Vec<_>>(),
        "warnings":model.eval_warnings,"slowestPartsMs":model.timings,"artifacts":[]});
    if let Some(obj) = payload.as_object_mut() {
        if !model.part_hashes.is_empty() && parts.len() <= 48 {
            obj.insert("partHashes".into(), json!(model.part_hashes));
        }
        if let Some(ref cs) = model.cache_summary {
            obj.insert("cacheSummary".into(), cs.clone());
        }
    }
    add_health(&mut payload, &parts);
    progress.emit("done", 100, "Validation complete");
    Ok(enforce_stdout_budget(payload, "validate", None))
}
