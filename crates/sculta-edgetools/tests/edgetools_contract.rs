//! Focused contract tests for `edgetools-sculta-rs` (EdgeAgentsTools v1.1.4).

use sculta_edgetools::actions::dispatch;
use sculta_edgetools::budget::enforce_stdout_budget;
use sculta_edgetools::progress::ProgressReporter;
use sculta_edgetools::request::ToolRequest;
use sculta_edgetools::sandbox::validate_safe_filename;
use sculta_edgetools::STDOUT_BUDGET_BYTES;
use serde_json::json;
use std::fs;
use std::path::PathBuf;

fn temp_test_dir(tag: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "edgetools_sculta_test_{}_{}",
        tag,
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create test temp dir");
    dir
}

#[test]
fn build_oneshot_defaults_and_multiformat_and_reject_blend() {
    let dir = temp_test_dir("build");
    let progress = ProgressReporter::new(false);

    let script = r#"units("mm")
flange = box(60, 40, 6)
  | bevel(vertical, 3)
  | cut(cyl(8, 12))
  | cut(cyl(2.5, 12), at=[(-22,-12,0), (-22,12,0), (22,-12,0), (22,12,0)])
"#;

    // 1) Omitted outputs -> default model.glb + preview.png
    let req = ToolRequest::from_json_str(&json!({
        "action": "build",
        "code": script,
        "output_dir": dir.to_string_lossy(),
        "lint": true
    }).to_string()).expect("valid request");
    let res = dispatch(&req, &progress).expect("build ok");
    assert_eq!(res["status"], "succeeded");
    assert_eq!(res["partCount"], 1);
    assert_eq!(res["parts"][0]["watertight"], true);
    let arts = res["artifacts"].as_array().expect("artifacts array");
    assert_eq!(arts.len(), 2);
    assert_eq!(arts[0]["name"], "model.glb");
    assert_eq!(arts[1]["name"], "preview.png");
    assert!(dir.join("model.glb").is_file());
    assert!(dir.join("preview.png").is_file());

    // 2) Explicit STEP + 3MF + SVG export
    let req2 = ToolRequest::from_json_str(&json!({
        "action": "build",
        "code": script,
        "output_dir": dir.to_string_lossy(),
        "outputs": ["flange.step", "flange.3mf", "flange.svg"]
    }).to_string()).expect("valid request");
    let res2 = dispatch(&req2, &progress).expect("multi-format build ok");
    assert_eq!(res2["artifacts"].as_array().expect("arts").len(), 3);
    assert!(dir.join("flange.step").is_file());
    assert!(dir.join("flange.3mf").is_file());
    assert!(dir.join("flange.svg").is_file());

    // 3) .blend must be rejected in zero-trust scratch container
    let req_blend = ToolRequest::from_json_str(&json!({
        "action": "build",
        "code": script,
        "output_dir": dir.to_string_lossy(),
        "outputs": ["out.blend"]
    }).to_string()).expect("parsed");
    let err = dispatch(&req_blend, &progress).expect_err("blend rejected");
    assert_eq!(err.code, "UNSUPPORTED_FORMAT");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn inspect_step_and_sculta_lazy_outputs() {
    let dir = temp_test_dir("inspect");
    let progress = ProgressReporter::new(false);

    let script = r#"units("mm")
w = 50.0 # [20..100, step=5] mm: Width
plate = box(w, 30, 6) | cut(cyl(5, 12))
"#;
    // Generate a STEP file first
    let build_req = ToolRequest::from_json_str(&json!({
        "action": "build",
        "code": script,
        "output_dir": dir.to_string_lossy(),
        "outputs": ["plate.step"]
    }).to_string()).expect("req");
    dispatch(&build_req, &progress).expect("step export ok");

    // Inspect the STEP file -> lazy /outputs (no extra files created!)
    let inspect_dir = dir.join("inspect_out");
    fs::create_dir_all(&inspect_dir).expect("dir");
    let insp_req = ToolRequest::from_json_str(&json!({
        "action": "inspect",
        "input_file": dir.join("plate.step").to_string_lossy(),
        "output_dir": inspect_dir.to_string_lossy(),
        "probe_point": [5.0, 0.0, 0.0]
    }).to_string()).expect("req");
    let res = dispatch(&insp_req, &progress).expect("inspect step ok");
    assert_eq!(res["status"], "succeeded");
    assert!(res["stepSummary"].is_object());
    assert!(res["features"].is_object());
    assert!(res["probe"].is_object());
    assert_eq!(res["artifacts"].as_array().expect("arts").len(), 0);
    assert_eq!(fs::read_dir(&inspect_dir).expect("rd").count(), 0);

    // Inspect inline script -> extracts params schema
    let script_insp = ToolRequest::from_json_str(&json!({
        "action": "inspect",
        "code": script
    }).to_string()).expect("req");
    let sres = dispatch(&script_insp, &progress).expect("inspect script ok");
    assert_eq!(sres["params"]["params"][0]["name"], "w");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn dfm_print_and_cnc_and_reference() {
    let dir = temp_test_dir("dfm");
    let progress = ProgressReporter::new(false);

    let script = r#"units("mm")
block = box(40, 30, 12, z0=0) | cut(cyl(4, 20, z0=-2))
"#;
    // 1) Print DFM with default dfm_heatmap.png
    let print_req = ToolRequest::from_json_str(&json!({
        "action": "dfm",
        "mode": "print",
        "code": script,
        "printer": "bambu_p1s",
        "material": "pla",
        "output_dir": dir.to_string_lossy()
    }).to_string()).expect("req");
    let pres = dispatch(&print_req, &progress).expect("print dfm ok");
    assert_eq!(pres["mode"], "print");
    assert_eq!(pres["printable"], true);
    assert_eq!(pres["artifacts"][0]["name"], "dfm_heatmap.png");
    assert!(dir.join("dfm_heatmap.png").is_file());

    // 2) CNC DFM lazy
    let cnc_req = ToolRequest::from_json_str(&json!({
        "action": "dfm",
        "mode": "cnc",
        "code": script,
        "machine": "3axis",
        "material": "alu6061"
    }).to_string()).expect("req");
    let cres = dispatch(&cnc_req, &progress).expect("cnc dfm ok");
    assert_eq!(cres["mode"], "cnc");
    assert!(cres["machinable"].is_boolean());

    // 3) Reference lookups (spec, topic, printers, iso_fit, fastener)
    let spec_res = dispatch(
        &ToolRequest::from_json_str(r#"{"action":"reference","kind":"spec"}"#).expect("req"),
        &progress,
    ).expect("spec ok");
    assert!(spec_res["spec"].as_str().expect("spec").contains("Sculta-Pipe"));

    let fit_res = dispatch(
        &ToolRequest::from_json_str(
            r#"{"action":"reference","kind":"iso_fit","nominal_mm":20,"hole":"H7","shaft":"g6"}"#,
        ).expect("req"),
        &progress,
    ).expect("fit ok");
    assert!(fit_res["fit"].is_object());

    let fast_res = dispatch(
        &ToolRequest::from_json_str(r#"{"action":"reference","kind":"fastener","fastener":"M4"}"#)
            .expect("req"),
        &progress,
    ).expect("fastener ok");
    assert_eq!(fast_res["fastener"]["size"], "M4");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn deterministic_double_run_and_security_and_budget_guardrails() {
    let dir1 = temp_test_dir("det1");
    let dir2 = temp_test_dir("det2");
    let progress = ProgressReporter::new(false);

    let script = r#"units("mm")
part = box(30, 20, 8) | bevel(vertical, 2) | cut(cyl(4, 14))
"#;
    let r1 = dispatch(
        &ToolRequest::from_json_str(&json!({
            "action": "build",
            "code": script,
            "output_dir": dir1.to_string_lossy(),
            "outputs": ["p.glb", "p.step", "p.png"]
        }).to_string()).expect("r1"),
        &progress,
    ).expect("run 1");
    let r2 = dispatch(
        &ToolRequest::from_json_str(&json!({
            "action": "build",
            "code": script,
            "output_dir": dir2.to_string_lossy(),
            "outputs": ["p.glb", "p.step", "p.png"]
        }).to_string()).expect("r2"),
        &progress,
    ).expect("run 2");

    let s1 = serde_json::to_string(&r1).expect("s1");
    let s2 = serde_json::to_string(&r2).expect("s2");
    assert_eq!(s1, s2, "stdout JSON must be byte-identical across runs for 0-credit cache hits");
    assert!(s1.len() <= STDOUT_BUDGET_BYTES);
    assert!(!s1.contains("elapsedMs"));

    // Security: invalid filenames rejected
    assert!(validate_safe_filename("../escape.glb").is_err());
    assert!(validate_safe_filename("sub/file.glb").is_err());
    assert!(validate_safe_filename(".hidden").is_err());
    assert!(validate_safe_filename("ok_part-1.glb").is_ok());

    // Security: arbitrary host filesystem load() blocked (allow_fs_import = false)
    let bad_load = ToolRequest::from_json_str(&json!({
        "action": "build",
        "code": "p = load(\"/etc/passwd\")",
        "outputs": []
    }).to_string()).expect("req");
    assert!(dispatch(&bad_load, &progress).is_err());

    // Budget overflow: >16KB payload trims strictly <= 16384 and spills full file
    let huge_items: Vec<String> = (0..600).map(|i| format!("item_record_payload_{i:04}_padding_text")).collect();
    let big = json!({
        "schemaVersion": "1.0.0",
        "action": "inspect",
        "status": "succeeded",
        "parts": huge_items,
        "artifacts": []
    });
    let trimmed = enforce_stdout_budget(big, "inspect", Some(&dir1));
    let out_str = serde_json::to_string(&trimmed).expect("trimmed");
    assert!(out_str.len() <= STDOUT_BUDGET_BYTES, "len={}", out_str.len());
    assert_eq!(trimmed["budget"]["truncated"], true);
    assert_eq!(trimmed["budget"]["overflowFile"], "inspect_full.json");
    assert!(dir1.join("inspect_full.json").is_file());

    let _ = fs::remove_dir_all(&dir1);
    let _ = fs::remove_dir_all(&dir2);
}

#[test]
fn validate_no_files_ring_health_and_comments() {
    let dir = temp_test_dir("validate");
    let run = |v| {
        dispatch(
            &ToolRequest::from_json_str(&serde_json::to_string(&v).unwrap()).unwrap(),
            &ProgressReporter::new(false),
        )
        .unwrap()
    };
    for v in [json!({"action":"validate"}), json!({"action":"build","dryRun":true})] {
        let mut v = v;
        v["output_dir"] = json!(dir);
        v["outputs"] = json!(["preview.png", "model.stl"]);
        v["emit_audit"] = json!(true);
        v["code"] = json!("# ring (3+ r>0 pts auto-close as hollow ring genus=1)\nrim = revolve([(2,0),(4,0),(4,1),(2,1),(2,0)]) # explicit closed loop\nhub = pipe(4,2,1,segs=24) # second ring\ncap = revolve([(0,0),(1,0),(1,1),(0,1)])\nauto_ring = revolve([(2,0),(4,0),(4,1),(2,1)])\narm = box(5//2,1,1,at=(2,0,0))\n | rot(0,90,0)");
        let r = run(v);
        assert_eq!(r["action"], "validate");
        assert_eq!(r["genusCounts"], json!({"0":2,"1":3}));
        assert_eq!(r["wtBad"], 0);
        assert_eq!(r["nmBad"], 0);
        let warns = r["warnings"].to_string();
        assert!(warns.contains("world origin"), "warns: {warns}");
        assert!(r["slowestPartsMs"].as_array().unwrap().len() >= 3);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    }
    let spec = run(json!({"action":"reference","kind":"spec_full"}));
    assert_eq!(spec["budget"]["truncated"], false);
    assert!(spec["spec"].as_str().unwrap().contains("bezier"));
}

#[test]
fn v050_language_and_primitives_and_floor_div() {
    let script = r#"units("mm")
# v0.5.0 floor division, conditional, comprehension filter, new primitives
n = 7 // 2
k = 4 if n == 3 else 1
xs = [i for i in range(6) if i >= k]
ball = icosphere(5, subdiv=1)
pill = capsule(2, 6, at=(20, 0, 0))
egg = ellipsoid(4, 3, 2, at=(-20, 0, 0))
row = box(2, 2, 2, at=[(i * 5, 20, 0) for i in xs])
"#;
    let req = ToolRequest::from_json_str(&json!({
        "action": "build",
        "code": script,
        "outputs": []
    }).to_string()).expect("req");
    let res = dispatch(&req, &ProgressReporter::new(false)).expect("v0.5.0 build ok");
    assert_eq!(res["status"], "succeeded");
    assert_eq!(res["partCount"], 4);
    assert_eq!(res["wtBad"], 0);
    assert_eq!(res["nmBad"], 0);
    let row = res["parts"].as_array().unwrap().iter().find(|p| p["name"] == "row").unwrap();
    assert_eq!(row["size"][0], 7.0); // x=20..25 -> centers 20,25 with width 2 -> span 7.0 (xs=[4,5])
}

#[test]
fn collect_multiple_script_issues() {
    for action in ["build", "validate"] {
        let v = json!({"action":action,"code":"a = box(1:2,3)\nb = missing_shape(2)\nc = extrude2d([(0,0),(2,2),(0,2),(2,0)],0,1)\nd = box(1,1,1)"});
        let err = dispatch(
            &ToolRequest::from_json_str(&v.to_string()).unwrap(),
            &ProgressReporter::new(false),
        )
        .unwrap_err();
        assert_eq!(err.issues.len(), 3, "{:?}", err);
        assert_eq!(err.issues[0]["col"], 10);
        for (i, issue) in err.issues.iter().enumerate() {
            assert_eq!(issue["line"], i + 1);
            assert!(!issue["snippet"].as_str().unwrap().is_empty());
            assert!(!issue["fixHint"].as_str().unwrap().is_empty());
        }
    }
}

#[test]
fn large_build_report_is_opt_in() {
    let dir = temp_test_dir("overflow");
    let code = (0..80)
        .map(|i| format!("box{i} = box(1,1,1)"))
        .collect::<Vec<_>>()
        .join("\n");
    for emit in [false, true] {
        let req = json!({"action":"build","code":code,"outputs":[],"output_dir":dir,"emit_audit":emit});
        let result = dispatch(
            &ToolRequest::from_json_str(&req.to_string()).unwrap(),
            &ProgressReporter::new(false),
        )
        .unwrap();
        assert!(result.to_string().len() <= STDOUT_BUDGET_BYTES);
        assert_eq!(result["genusCounts"]["0"], 80);
        assert_eq!(fs::read_dir(&dir).unwrap().count(), usize::from(emit));
        assert_eq!(dir.join("build_full.json").is_file(), emit);
    }
}

#[test]
fn axial_profiles_pivot_and_copies() {
    let code = r#"a = extrude_x([(2,3),(4,3),(4,6),(2,6)],10,15)
b = extrude_y([(2,3),(4,3),(4,6),(2,6)],10,15)
c = box(4,2,2,at=(10,0,0)) | rotate_local(0,0,90)
c | mirror_copy(x, "_other")
wing = extrude_y(airfoil(100,10,2,4),0,12)
ring = pipe(3,2,4)
assert_genus(ring,1)
assert_watertight()
sec = [(0,[(0,0),(1,0),(1,1),(0,1)]),(2,[(0,0),(1,0),(1,1),(0,1)])]
d = loft_x(sec)
e = loft_y(sec)"#;
    let run = |code: &str| {
        dispatch(
            &ToolRequest::from_json_str(&json!({"action":"build","code":code,"outputs":[]}).to_string()).unwrap(),
            &ProgressReporter::new(false),
        )
    };
    let result = run(code).unwrap();
    let find = |name: &str| {
        result["parts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == name)
            .unwrap()
            .clone()
    };
    assert_eq!(find("a")["bboxMin"], json!([10.0, 2.0, 3.0]));
    assert_eq!(find("b")["bboxMax"], json!([4.0, 15.0, 6.0]));
    assert_eq!(find("c")["bboxMin"], json!([9.0, -2.0, -1.0]));
    assert_eq!(find("c_other")["bboxMax"], json!([-9.0, 2.0, 1.0]));
    assert_eq!(find("d")["size"][0], 2.0);
    assert_eq!(find("e")["size"][1], 2.0);
    assert_eq!(find("wing")["watertight"], true);
    assert!(run("p = box(1,2,3)\nassert_genus(p,1)").is_err());
}

#[test]
fn batch_views_use_one_scene_and_respect_file_limit() {
    let dir = temp_test_dir("views");
    let mut v = json!({"action":"build","code":"p=box(1,2,3)","views":["iso","rear"],"camera":{"pos":[4,4,4],"target":[0,0,0],"fov":50},"output_dir":dir,"size":128});
    let req = ToolRequest::from_json_str(&v.to_string()).unwrap();
    let result = dispatch(&req, &ProgressReporter::new(false)).unwrap();
    assert_eq!(result["artifacts"].as_array().unwrap().len(), 3);
    assert!(dir.join("preview_camera.png").is_file());
    assert!(dir.join("preview_iso.png").is_file() && dir.join("preview_back.png").is_file());
    v["views"] = json!(["rear", "back"]);
    assert!(ToolRequest::from_json_str(&v.to_string()).is_err());
    v["views"] = json!(["front", "iso", "left", "top", "back", "right", "quad"]);
    v["outputs"] = json!(["a.glb", "b.stl"]);
    assert!(ToolRequest::from_json_str(&v.to_string()).is_err());
}

#[test]
fn part_hash_incremental_reuse() {
    let dir = temp_test_dir("part_cache");
    let progress = ProgressReporter::new(false);

    let script1 = r#"units("mm")
base = box(20, 20, 4)
boss = cyl(4, 10, at=(0, 0, 7))
"#;
    let req1 = ToolRequest::from_json_str(&json!({
        "action": "build",
        "code": script1,
        "output_dir": dir.to_string_lossy(),
        "outputs": ["model.glb"]
    }).to_string()).expect("req1");
    let res1 = dispatch(&req1, &progress).expect("build 1 ok");
    let h1_base = res1["partHashes"]["base"].as_str().expect("base hash");
    let h1_boss = res1["partHashes"]["boss"].as_str().expect("boss hash");
    assert!(h1_base.starts_with("sha256:"));
    assert!(h1_boss.starts_with("sha256:"));

    // Run 2: modify only boss; reuse base from model.glb
    let script2 = r#"units("mm")
base = box(20, 20, 4)
boss = cyl(6, 12, at=(0, 0, 8))
"#;
    let req2 = ToolRequest::from_json_str(&json!({
        "action": "build",
        "code": script2,
        "output_dir": dir.to_string_lossy(),
        "outputs": [],
        "prev_glb": dir.join("model.glb").to_string_lossy(),
        "prev_hashes": res1["partHashes"]
    }).to_string()).expect("req2");
    let res2 = dispatch(&req2, &progress).expect("build 2 ok");
    assert_eq!(res2["cacheSummary"]["reused"], json!(["base"]));
    assert_eq!(res2["cacheSummary"]["rebuilt"], json!(["boss"]));
    assert_eq!(res2["cacheSummary"]["hitCount"], 1);
    assert_eq!(res2["cacheSummary"]["missCount"], 1);
    assert_eq!(res2["partHashes"]["base"], h1_base);
    assert_ne!(res2["partHashes"]["boss"], h1_boss);
    assert_eq!(res2["wtBad"], 0);
    assert_eq!(res2["nmBad"], 0);
    let find_part = |res: &serde_json::Value, name: &str| {
        res["parts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == name)
            .unwrap()
            .clone()
    };
    let base2 = find_part(&res2, "base");
    let boss2 = find_part(&res2, "boss");
    for (i, expected) in [20.0, 20.0, 4.0].iter().enumerate() {
        assert!((base2["size"][i].as_f64().unwrap() - expected).abs() < 1e-3);
    }
    for (i, expected) in [12.0, 12.0, 12.0].iter().enumerate() {
        assert!((boss2["size"][i].as_f64().unwrap() - expected).abs() < 1e-3);
    }

    // Run 3: downstream boolean op uses reused `base` directly from parser() pre-populated vars
    let script3 = r#"units("mm")
base = box(20, 20, 4)
cap = base | cut(cyl(3, 10))
"#;
    let req3 = ToolRequest::from_json_str(&json!({
        "action": "build",
        "code": script3,
        "output_dir": dir.to_string_lossy(),
        "outputs": [],
        "prev_glb": dir.join("model.glb").to_string_lossy(),
        "prev_hashes": res1["partHashes"]
    }).to_string()).expect("req3");
    let res3 = dispatch(&req3, &progress).expect("build 3 ok");
    assert_eq!(res3["cacheSummary"]["reused"], json!(["base"]));
    assert_eq!(res3["cacheSummary"]["rebuilt"], json!(["cap"]));
    assert_eq!(res3["wtBad"], 0);
    assert_eq!(res3["nmBad"], 0);
    let cap3 = find_part(&res3, "cap");
    assert_eq!(cap3["genus"], 1);

    let _ = fs::remove_dir_all(&dir);
}
