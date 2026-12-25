//! Typed request parsing & validation for `edgetools-sculta-rs`.

use crate::{DEFAULT_PNG_SIZE, MAX_OUTPUT_FILES, MAX_PNG_SIZE, MIN_PNG_SIZE};
use sculta_cad::NamedAnchor;
use serde::Deserialize;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActionKind {
    Build,
    Validate,
    Inspect,
    Dfm,
    Reference,
}

impl ActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Build => "build",
            Self::Validate => "validate",
            Self::Inspect => "inspect",
            Self::Dfm => "dfm",
            Self::Reference => "reference",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "build" => Ok(Self::Build),
            "validate" => Ok(Self::Validate),
            "inspect" => Ok(Self::Inspect),
            "dfm" => Ok(Self::Dfm),
            "reference" => Ok(Self::Reference),
            other => Err(format!(
                "unknown action '{other}' (expected: build, validate, inspect, dfm, reference)"
            )),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DfmMode {
    Print,
    Cnc,
}

impl DfmMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Print => "print",
            Self::Cnc => "cnc",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "print" | "3dprint" | "additive" => Ok(Self::Print),
            "cnc" | "subtractive" => Ok(Self::Cnc),
            other => Err(format!("unknown dfm mode '{other}' (expected: print, cnc)")),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReferenceKind {
    Spec,
    SpecFull,
    Printers,
    Materials,
    HeatInserts,
    IsoFit,
    Fastener,
}

impl ReferenceKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Spec => "spec",
            Self::SpecFull => "spec_full",
            Self::Printers => "printers",
            Self::Materials => "materials",
            Self::HeatInserts => "heat_inserts",
            Self::IsoFit => "iso_fit",
            Self::Fastener => "fastener",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "spec" => Ok(Self::Spec),
            "spec_full" => Ok(Self::SpecFull),
            "printers" | "printer" => Ok(Self::Printers),
            "materials" | "material" => Ok(Self::Materials),
            "heat_inserts" | "heat_insert" | "inserts" => Ok(Self::HeatInserts),
            "iso_fit" | "fit" => Ok(Self::IsoFit),
            "fastener" | "fasteners" | "hardware" => Ok(Self::Fastener),
            other => Err(format!(
                "unknown reference kind '{other}' (expected: spec, spec_full, printers, materials, heat_inserts, iso_fit, fastener)"
            )),
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CameraRequest {
    pub pos: [f64; 3],
    pub target: [f64; 3],
    pub up: Option<[f64; 3]>,
    pub fov: f64,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct RawRequest {
    #[serde(rename = "dryRun")]
    pub dry_run: Option<bool>,
    pub action: Option<String>,
    pub code: Option<String>,
    pub input_file: Option<String>,
    pub output_dir: Option<String>,
    pub outputs: Option<Vec<String>>,
    pub dialect: Option<String>,
    pub unit: Option<String>,
    pub scale: Option<f64>,
    pub strict: Option<bool>,
    pub scene: Option<bool>,
    pub part: Option<String>,
    pub lint: Option<bool>,
    pub lint_profile: Option<String>,
    pub view: Option<String>,
    pub views: Option<Vec<String>>,
    pub camera: Option<CameraRequest>,
    pub size: Option<usize>,
    pub params: Option<BTreeMap<String, f64>>,
    pub enforce_bounds: Option<bool>,
    pub include_features: Option<bool>,
    pub probe_point: Option<[f64; 3]>,
    pub anchors: Option<Vec<NamedAnchor>>,
    pub section_z: Option<f64>,
    pub clearance_parts: Option<[String; 2]>,
    pub mode: Option<String>,
    pub printer: Option<String>,
    pub material: Option<String>,
    pub auto_orient: Option<bool>,
    pub machine: Option<String>,
    pub min_endmill_radius_mm: Option<f64>,
    pub kind: Option<String>,
    pub topic: Option<String>,
    pub tech: Option<String>,
    pub name: Option<String>,
    pub nominal_mm: Option<f64>,
    pub hole: Option<String>,
    pub shaft: Option<String>,
    pub fastener: Option<String>,
    pub prev_glb: Option<String>,
    pub prev_hashes: Option<BTreeMap<String, String>>,
    pub emit_audit: Option<bool>,
}

#[derive(Debug, Clone)]
pub struct ToolRequest {
    pub action: ActionKind,
    pub code: Option<String>,
    pub input_file: Option<String>,
    pub output_dir: Option<String>,
    pub outputs: Option<Vec<String>>,
    pub dialect: String,
    pub unit: Option<String>,
    pub scale: Option<f64>,
    pub strict: bool,
    pub scene: Option<bool>,
    pub part: Option<String>,
    pub lint: bool,
    pub lint_profile: Option<String>,
    pub view: String,
    pub views: Vec<String>,
    pub camera: Option<CameraRequest>,
    pub size: usize,
    pub params: BTreeMap<String, f64>,
    pub enforce_bounds: bool,
    pub include_features: bool,
    pub probe_point: Option<[f64; 3]>,
    pub anchors: Vec<NamedAnchor>,
    pub section_z: Option<f64>,
    pub clearance_parts: Option<[String; 2]>,
    pub dfm_mode: DfmMode,
    pub printer: Option<String>,
    pub material: Option<String>,
    pub auto_orient: bool,
    pub machine: Option<String>,
    pub min_endmill_radius_mm: Option<f64>,
    pub reference_kind: ReferenceKind,
    pub topic: Option<String>,
    pub tech: Option<String>,
    pub name: Option<String>,
    pub nominal_mm: Option<f64>,
    pub hole: Option<String>,
    pub shaft: Option<String>,
    pub fastener: Option<String>,
    pub prev_glb: Option<String>,
    pub prev_hashes: BTreeMap<String, String>,
    pub emit_audit: bool,
}

impl ToolRequest {
    pub fn from_json_str(raw: &str) -> Result<Self, String> {
        let trimmed = raw.trim();
        let parsed: RawRequest = if trimmed.is_empty() {
            RawRequest::default()
        } else {
            serde_json::from_str(trimmed).map_err(|e| format!("invalid JSON request: {e}"))?
        };
        Self::from_raw(parsed)
    }

    pub fn from_raw(raw: RawRequest) -> Result<Self, String> {
        let action = match raw.action.as_deref() {
            Some(a) => ActionKind::parse(a)?,
            None => {
                if raw.kind.is_some()
                    || raw.topic.is_some()
                    || raw.nominal_mm.is_some()
                    || raw.fastener.is_some()
                {
                    ActionKind::Reference
                } else if raw.mode.is_some() || raw.printer.is_some() || raw.machine.is_some() {
                    ActionKind::Dfm
                } else if raw.code.as_deref().is_some_and(|s| !s.trim().is_empty()) {
                    ActionKind::Build
                } else {
                    ActionKind::Inspect
                }
            }
        };

        let action = if raw.dry_run == Some(true) {
            ActionKind::Validate
        } else {
            action
        };
        let prev_glb = raw.prev_glb.filter(|s| !s.trim().is_empty());
        let prev_hashes = raw.prev_hashes.unwrap_or_default();
        if prev_glb.is_some() && !matches!(action, ActionKind::Build | ActionKind::Validate) {
            return Err("prev_glb is available on build/validate only".into());
        }
        if let Some(ref outs) = raw.outputs {
            if outs.len() > MAX_OUTPUT_FILES {
                return Err(format!(
                    "outputs list exceeds maximum of {MAX_OUTPUT_FILES} files per invocation"
                ));
            }
            for name in outs {
                crate::sandbox::validate_safe_filename(name)?;
            }
        }

        if let Some(s) = raw.scale {
            if !s.is_finite() || s <= 0.0 {
                return Err(format!("scale must be finite and > 0, got {s}"));
            }
        }
        if let Some(r) = raw.min_endmill_radius_mm {
            if !r.is_finite() || r <= 0.0 {
                return Err(format!("min_endmill_radius_mm must be finite and > 0, got {r}"));
            }
        }

        let view = raw
            .view
            .unwrap_or_else(|| "quad".to_string())
            .trim()
            .to_ascii_lowercase();
        match view.as_str() {
            "quad" | "iso" | "front" | "back" | "right" | "left" | "top" => {}
            other => {
                return Err(format!(
                    "unknown view '{other}' (expected: quad, iso, front, back, right, left, top)"
                ));
            }
        }

        let mut views = Vec::new();
        for value in raw.views.unwrap_or_default() {
            if action != ActionKind::Build && action != ActionKind::Validate {
                return Err("views is available on build only".into());
            }
            let name = value.trim().to_ascii_lowercase();
            let name = if name == "rear" { "back".to_string() } else { name };
            if !matches!(
                name.as_str(),
                "quad" | "iso" | "front" | "back" | "right" | "left" | "top"
            ) {
                return Err(format!("unknown preview view '{name}'"));
            }
            let filename = format!("preview_{name}.png");
            if views.contains(&name) || raw.outputs.as_ref().is_some_and(|v| v.contains(&filename)) {
                return Err(format!("duplicate view output {filename}"));
            }
            views.push(name);
        }
        if let Some(camera) = &raw.camera {
            if !matches!(action, ActionKind::Build | ActionKind::Validate)
                || !(camera.fov > 0.0 && camera.fov < 180.0)
                || camera.pos == camera.target
                || raw
                    .outputs
                    .as_ref()
                    .is_some_and(|v| v.iter().any(|s| s == "preview_camera.png"))
            {
                return Err("invalid camera, action or duplicate preview_camera.png".into());
            }
            views.push("camera".into());
        }
        if views.len() + raw.outputs.as_ref().map_or(0, Vec::len) > MAX_OUTPUT_FILES {
            return Err(format!("outputs and views exceed {MAX_OUTPUT_FILES} files"));
        }

        let size = raw
            .size
            .unwrap_or(DEFAULT_PNG_SIZE)
            .clamp(MIN_PNG_SIZE, MAX_PNG_SIZE);

        let dfm_mode = match raw.mode.as_deref() {
            Some(m) => DfmMode::parse(m)?,
            None => {
                if raw.machine.is_some() && raw.printer.is_none() {
                    DfmMode::Cnc
                } else {
                    DfmMode::Print
                }
            }
        };

        let reference_kind = match raw.kind.as_deref() {
            Some(k) => ReferenceKind::parse(k)?,
            None => {
                if raw.nominal_mm.is_some() || raw.hole.is_some() || raw.shaft.is_some() {
                    ReferenceKind::IsoFit
                } else if raw.fastener.is_some() {
                    ReferenceKind::Fastener
                } else {
                    ReferenceKind::Spec
                }
            }
        };

        Ok(Self {
            action,
            code: raw.code.filter(|s| !s.trim().is_empty()),
            input_file: raw.input_file.filter(|s| !s.trim().is_empty()),
            output_dir: raw.output_dir.filter(|s| !s.trim().is_empty()),
            outputs: raw.outputs,
            dialect: raw.dialect.unwrap_or_else(|| "pipe".to_string()),
            unit: raw.unit.filter(|s| !s.trim().is_empty()),
            scale: raw.scale,
            strict: raw.strict.unwrap_or(true),
            scene: raw.scene,
            part: raw.part.filter(|s| !s.trim().is_empty()),
            lint: raw.lint.unwrap_or(false),
            lint_profile: raw.lint_profile.filter(|s| !s.trim().is_empty()),
            view,
            views,
            camera: raw.camera,
            size,
            params: raw.params.unwrap_or_default(),
            enforce_bounds: raw.enforce_bounds.unwrap_or(true),
            include_features: raw.include_features.unwrap_or(true),
            probe_point: raw.probe_point,
            anchors: raw.anchors.unwrap_or_default(),
            section_z: raw.section_z,
            clearance_parts: raw.clearance_parts,
            dfm_mode,
            printer: raw.printer.filter(|s| !s.trim().is_empty()),
            material: raw.material.filter(|s| !s.trim().is_empty()),
            auto_orient: raw.auto_orient.unwrap_or(false),
            machine: raw.machine.filter(|s| !s.trim().is_empty()),
            min_endmill_radius_mm: raw.min_endmill_radius_mm,
            reference_kind,
            topic: raw.topic.filter(|s| !s.trim().is_empty()),
            tech: raw.tech.filter(|s| !s.trim().is_empty()),
            name: raw.name.filter(|s| !s.trim().is_empty()),
            nominal_mm: raw.nominal_mm,
            hole: raw.hole.filter(|s| !s.trim().is_empty()),
            shaft: raw.shaft.filter(|s| !s.trim().is_empty()),
            fastener: raw.fastener.filter(|s| !s.trim().is_empty()),
            prev_glb,
            prev_hashes,
            emit_audit: raw.emit_audit.unwrap_or(false),
        })
    }
}
