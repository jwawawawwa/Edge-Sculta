//! EdgeAgentsTools v1.1.4 zero-trust `cli-json` & CLI entrypoint for `edgetools-sculta-rs`.
//!
//! Exit codes:
//! - 0: Succeeded (compact deterministic JSON on stdout)
//! - 2: CLI flag usage error
//! - 3: Request rejected or geometry/DFM failure (structured error envelope on stdout)

use sculta_edgetools::actions::{dispatch, ActionError};
use sculta_edgetools::progress::ProgressReporter;
use sculta_edgetools::request::{RawRequest, ToolRequest};
use sculta_edgetools::{SCHEMA_VERSION, TOOL_ID, TOOL_VERSION};
use serde_json::{json, Value};
use std::env;
use std::io::{self, Read};
use std::process;

enum CliMode {
    Stdin { pretty: bool, progress: bool },
    Flags { req: Box<RawRequest>, pretty: bool, progress: bool },
}

fn print_usage() {
    eprintln!(
        "{TOOL_ID} v{TOOL_VERSION} (EdgeAgentsTools v1.1.4 zero-trust cli-json)\n\
         Usage:\n\
         \x20 echo '{{\"action\":\"build\",\"code\":\"units(\\\"mm\\\")\\np=box(40,20,5)\"}}' | {TOOL_ID}\n\
         \x20 {TOOL_ID} --action <build|validate|inspect|dfm|reference> [options]\n\
         Options:\n\
         \x20 --action <act>          build | validate | inspect | dfm | reference\n\
         \x20 --code <script>         Inline Sculta-Pipe / Sculta-DSL script\n\
         \x20 -i, --input <path>      Input file (.sculta/.step/.glb/.obj/.stl) or filename in EDGETOOLS_INPUT_DIR\n\
         \x20 -o, --output-dir <dir>  Output artifact directory (default: EDGETOOLS_OUTPUT_DIR or /outputs)\n\
         \x20 --outputs <a,b,...>     Comma-separated artifact filenames to write (pass '' for none)\n\
         \x20 --unit <u>              m | cm | mm | um | in | ft | auto\n\
         \x20 --dialect <d>           pipe | compact (default: pipe)\n\
         \x20 --strict / --no-strict  Enforce strict watertight manifold checks (default: true)\n\
         \x20 --lint                  Run Layer A craftsmanship lint + assembly contact graph\n\
         \x20 --view <v>              quad | iso | front | back | right | left | top (default: quad)\n\
         \x20 --size <px>             PNG render size 128..2048 (default: 512)\n\
         \x20 --mode <print|cnc>      DFM mode (default: print)\n\
         \x20 --printer <id>          3D printer profile (default: bambu_p1s)\n\
         \x20 --material <id>         Filament/resin or CNC material\n\
         \x20 --machine <id>          CNC machine: 3axis | 5axis | lathe\n\
         \x20 --auto-orient           Enable 3D print auto-orientation\n\
         \x20 --kind <k>              reference kind: spec | spec_full | printers | materials | heat_inserts | iso_fit | fastener\n\
         \x20 --topic <t>             spec topic: deform | curves | uv | remesh | scene | gbnf\n\
         \x20 --views <list>          Comma-separated build preview views\n\
         \x20 --emit-audit            Include a full build report\n\
         \x20 --no-progress           Suppress stderr NDJSON progress events\n\
         \x20 --pretty                Pretty-print stdout JSON\n\
         \x20 -h, --help              Show help\n\
         \x20 -V, --version           Show version"
    );
}

fn next_val(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("{flag} requires a value"))
}

fn parse_cli() -> Result<CliMode, String> {
    let mut args = env::args().skip(1);
    let mut raw = RawRequest::default();
    let mut has_request_flags = false;
    let mut pretty = false;
    let mut progress = true;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => {
                print_usage();
                process::exit(0);
            }
            "-V" | "--version" => {
                println!("{TOOL_ID} {TOOL_VERSION}");
                process::exit(0);
            }
            "--pretty" => pretty = true,
            "--no-progress" => progress = false,
            "--action" => {
                raw.action = Some(next_val(&mut args, "--action")?);
                has_request_flags = true;
            }
            "--code" => {
                raw.code = Some(next_val(&mut args, "--code")?);
                has_request_flags = true;
            }
            "-i" | "--input" => {
                raw.input_file = Some(next_val(&mut args, &arg)?);
                has_request_flags = true;
            }
            "-o" | "--output-dir" => {
                raw.output_dir = Some(next_val(&mut args, &arg)?);
                has_request_flags = true;
            }
            "--outputs" => {
                let v = next_val(&mut args, "--outputs")?;
                let list: Vec<String> = v
                    .split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect();
                raw.outputs = Some(list);
                has_request_flags = true;
            }
            "--unit" => {
                raw.unit = Some(next_val(&mut args, "--unit")?);
                has_request_flags = true;
            }
            "--dialect" => {
                raw.dialect = Some(next_val(&mut args, "--dialect")?);
                has_request_flags = true;
            }
            "--strict" => {
                raw.strict = Some(true);
                has_request_flags = true;
            }
            "--no-strict" => {
                raw.strict = Some(false);
                has_request_flags = true;
            }
            "--lint" => {
                raw.lint = Some(true);
                has_request_flags = true;
            }
            "--views" => {
                raw.views = Some(next_val(&mut args, "--views")?.split(',').map(str::to_string).collect());
                has_request_flags = true;
            }
            "--emit-audit" => {
                raw.emit_audit = Some(true);
                has_request_flags = true;
            }
            "--view" => {
                raw.view = Some(next_val(&mut args, "--view")?);
                has_request_flags = true;
            }
            "--size" => {
                let v = next_val(&mut args, "--size")?;
                let n = v
                    .parse::<usize>()
                    .map_err(|_| format!("invalid --size '{v}'"))?;
                raw.size = Some(n);
                has_request_flags = true;
            }
            "--mode" => {
                raw.mode = Some(next_val(&mut args, "--mode")?);
                has_request_flags = true;
            }
            "--printer" => {
                raw.printer = Some(next_val(&mut args, "--printer")?);
                has_request_flags = true;
            }
            "--material" => {
                raw.material = Some(next_val(&mut args, "--material")?);
                has_request_flags = true;
            }
            "--machine" => {
                raw.machine = Some(next_val(&mut args, "--machine")?);
                has_request_flags = true;
            }
            "--auto-orient" => {
                raw.auto_orient = Some(true);
                has_request_flags = true;
            }
            "--kind" => {
                raw.kind = Some(next_val(&mut args, "--kind")?);
                has_request_flags = true;
            }
            "--topic" => {
                raw.topic = Some(next_val(&mut args, "--topic")?);
                has_request_flags = true;
            }
            other => return Err(format!("unknown argument '{other}' (use --help)")),
        }
    }

    if has_request_flags {
        Ok(CliMode::Flags {
            req: Box::new(raw),
            pretty,
            progress,
        })
    } else {
        Ok(CliMode::Stdin { pretty, progress })
    }
}

fn emit_json(val: &Value, pretty: bool) {
    let serialized = if pretty {
        serde_json::to_string_pretty(val)
    } else {
        serde_json::to_string(val)
    };
    match serialized {
        Ok(s) => println!("{s}"),
        Err(e) => println!(
            "{}",
            json!({
                "schemaVersion": SCHEMA_VERSION,
                "tool": TOOL_ID,
                "status": "rejected",
                "error": { "code": "SERIALIZE_ERROR", "message": e.to_string() }
            })
        ),
    }
}

fn emit_rejected(err: &ActionError, pretty: bool) {
    let response = json!({
            "schemaVersion": SCHEMA_VERSION,
            "tool": TOOL_ID,
            "status": "rejected",
            "error": {
                "code": err.code,
                "message": err.message.chars().take(512).collect::<String>(),
            },
            "issueCount": err.issues.len(),
            "issues": err.issues,
        });
    emit_json(&sculta_edgetools::budget::enforce_stdout_budget(response, "error", None), pretty);
}

fn main() {
    let mode = match parse_cli() {
        Ok(m) => m,
        Err(msg) => {
            eprintln!("error: {msg}");
            process::exit(2);
        }
    };

    let (req_res, pretty, progress_enabled) = match mode {
        CliMode::Stdin { pretty, progress } => {
            let mut buf = String::new();
            let res = io::stdin()
                .read_to_string(&mut buf)
                .map_err(|e| format!("failed reading stdin: {e}"))
                .and_then(|_| ToolRequest::from_json_str(&buf));
            (res, pretty, progress)
        }
        CliMode::Flags {
            req,
            pretty,
            progress,
        } => (ToolRequest::from_raw(*req), pretty, progress),
    };

    let req = match req_res {
        Ok(r) => r,
        Err(msg) => {
            emit_rejected(&ActionError::new("INVALID_REQUEST", msg), pretty);
            process::exit(3);
        }
    };

    let progress = ProgressReporter::new(progress_enabled);
    match dispatch(&req, &progress) {
        Ok(val) => {
            emit_json(&val, pretty);
        }
        Err(err) => {
            emit_rejected(&err, pretty);
            process::exit(3);
        }
    }
}
