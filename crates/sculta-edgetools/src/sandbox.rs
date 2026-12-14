//! Zero-trust sandboxed filesystem helpers for EDGETOOLS_INPUT_DIR and EDGETOOLS_OUTPUT_DIR.

use crate::sha256::sha256_prefixed;
use crate::{MAX_INPUT_BYTES, MAX_TOTAL_ASSETS_BYTES};
use sculta_core::Scene;
use serde::Serialize;
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ArtifactMeta {
    pub name: String,
    pub format: String,
    pub size_bytes: usize,
    pub sha256: String,
}

/// Validates a flat attachment filename matching EdgeAgentsTools platform rules:
/// `^[a-zA-Z0-9][a-zA-Z0-9._-]{0,127}$` and no `..` substring.
pub fn validate_safe_filename(name: &str) -> Result<(), String> {
    if name.is_empty() || name.len() > 128 {
        return Err(format!(
            "invalid filename '{name}': length must be 1..=128 bytes"
        ));
    }
    if name.contains("..") {
        return Err(format!("invalid filename '{name}': '..' is forbidden"));
    }
    let bytes = name.as_bytes();
    if !bytes[0].is_ascii_alphanumeric() {
        return Err(format!(
            "invalid filename '{name}': must start with ASCII alphanumeric"
        ));
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(format!(
            "invalid filename '{name}': only [a-zA-Z0-9._-] characters are allowed"
        ));
    }
    Ok(())
}

/// Returns `(input_dir, strict_env_enforced)`.
pub fn resolve_input_dir() -> (PathBuf, bool) {
    if let Ok(raw) = env::var("EDGETOOLS_INPUT_DIR") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return (PathBuf::from(trimmed), true);
        }
    }
    let default_dir = PathBuf::from("/inputs");
    let exists = default_dir.is_dir();
    (default_dir, exists)
}

/// Resolves the output directory (explicit request override > EDGETOOLS_OUTPUT_DIR > existing `/outputs`).
pub fn resolve_output_dir(explicit: Option<&str>) -> Result<Option<PathBuf>, String> {
    if let Some(raw) = explicit {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        if trimmed.contains('\0') {
            return Err("output_dir must not contain NUL bytes".into());
        }
        let p = PathBuf::from(trimmed);
        for comp in p.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(format!("output_dir '{trimmed}' must not contain '..'"));
            }
        }
        // If EDGETOOLS_OUTPUT_DIR is enforced in container, disallow escaping it.
        if let Ok(env_out) = env::var("EDGETOOLS_OUTPUT_DIR") {
            let env_trimmed = env_out.trim();
            if !env_trimmed.is_empty() {
                let env_path = PathBuf::from(env_trimmed);
                if p != env_path {
                    return Err(format!(
                        "output_dir '{trimmed}' must match EDGETOOLS_OUTPUT_DIR ('{env_trimmed}') in sandboxed mode"
                    ));
                }
            }
        }
        return Ok(Some(p));
    }

    if let Ok(raw) = env::var("EDGETOOLS_OUTPUT_DIR") {
        let trimmed = raw.trim();
        if !trimmed.is_empty() {
            return Ok(Some(PathBuf::from(trimmed)));
        }
    }

    let default_out = PathBuf::from("/outputs");
    if default_out.is_dir() {
        return Ok(Some(default_out));
    }
    Ok(None)
}

/// Resolves an input file path according to EdgeAgentsTools v1.1.4 zero-friction rules:
/// - Explicit relative name resolves inside `input_dir`.
/// - Explicit absolute path is allowed inside `input_dir` (or directly on local CLI when no sandbox dir is mounted).
/// - Omitted `input_file` auto-selects the sole regular file in `input_dir`.
pub fn resolve_input_file(
    input_file: Option<&str>,
    input_dir: &Path,
    strict_sandbox: bool,
) -> Result<PathBuf, String> {
    if let Some(raw) = input_file {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err("input_file must not be empty".into());
        }
        if trimmed.contains('\0') {
            return Err("input_file must not contain NUL bytes".into());
        }
        let candidate_raw = Path::new(trimmed);
        for comp in candidate_raw.components() {
            if matches!(comp, Component::ParentDir) {
                return Err(format!("input_file '{trimmed}' must not contain '..'"));
            }
        }

        let resolved = if candidate_raw.is_absolute() {
            candidate_raw.to_path_buf()
        } else if input_dir.is_dir() {
            input_dir.join(candidate_raw)
        } else {
            candidate_raw.to_path_buf()
        };

        // Reject symlinks explicitly.
        let meta = fs::symlink_metadata(&resolved)
            .map_err(|e| format!("cannot access input_file '{trimmed}': {e}"))?;
        if meta.file_type().is_symlink() {
            return Err(format!("input_file '{trimmed}' must not be a symlink"));
        }
        if !meta.is_file() {
            return Err(format!("input_file '{trimmed}' is not a regular file"));
        }

        if strict_sandbox && input_dir.is_dir() {
            let canon_root = fs::canonicalize(input_dir)
                .map_err(|e| format!("cannot canonicalize input dir: {e}"))?;
            let canon_file = fs::canonicalize(&resolved)
                .map_err(|e| format!("cannot canonicalize input_file '{trimmed}': {e}"))?;
            if !canon_file.starts_with(&canon_root) {
                return Err(format!(
                    "input_file '{trimmed}' escapes allowed input directory"
                ));
            }
            return Ok(canon_file);
        }

        return Ok(resolved);
    }

    // Omitted input_file -> auto-select sole regular file in input_dir.
    if !input_dir.is_dir() {
        return Err(
            "no input_file provided and EDGETOOLS_INPUT_DIR is not mounted".into(),
        );
    }
    let mut files = list_regular_files(input_dir)?;
    files.sort();
    match files.len() {
        0 => Err(format!(
            "no input_file provided and input directory '{}' is empty",
            input_dir.display()
        )),
        1 => Ok(input_dir.join(&files[0])),
        _ => Err(format!(
            "multiple files in input directory; specify input_file from: [{}]",
            files.join(", ")
        )),
    }
}

/// Lists sorted regular non-symlink filenames directly inside `dir`.
pub fn list_regular_files(dir: &Path) -> Result<Vec<String>, String> {
    let entries = fs::read_dir(dir)
        .map_err(|e| format!("failed reading directory '{}': {e}", dir.display()))?;
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| format!("failed reading directory entry: {e}"))?;
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() || !ft.is_file() {
            continue;
        }
        if let Some(name) = entry.file_name().to_str() {
            names.push(name.to_string());
        }
    }
    names.sort();
    Ok(names)
}

/// Reads a regular non-symlink file with a hard byte ceiling to prevent OOM.
pub fn read_bounded_file(path: &Path, max_bytes: u64) -> Result<Vec<u8>, String> {
    let meta = fs::symlink_metadata(path)
        .map_err(|e| format!("cannot stat '{}': {e}", path.display()))?;
    if meta.file_type().is_symlink() {
        return Err(format!("refusing to read symlink '{}'", path.display()));
    }
    if !meta.is_file() {
        return Err(format!("'{}' is not a regular file", path.display()));
    }
    if meta.len() > max_bytes {
        return Err(format!(
            "file '{}' ({} bytes) exceeds maximum allowed size ({} bytes)",
            path.display(),
            meta.len(),
            max_bytes
        ));
    }
    let file = File::open(path).map_err(|e| format!("cannot open '{}': {e}", path.display()))?;
    let mut buf = Vec::with_capacity(meta.len().min(max_bytes) as usize);
    let mut limited = file.take(max_bytes.saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed reading '{}': {e}", path.display()))?;
    if buf.len() as u64 > max_bytes {
        return Err(format!(
            "file '{}' grew past maximum allowed size ({} bytes)",
            path.display(),
            max_bytes
        ));
    }
    Ok(buf)
}

/// Configures a zero-trust sandboxed `Scene` (`allow_fs_import = false`) and selectively
/// preloads only the staged `/inputs` mesh assets referenced by `script` into `scene.assets`.
pub fn configure_sandboxed_scene(
    scene: &mut Scene,
    script: &str,
    input_dir: &Path,
) -> Result<usize, String> {
    scene.allow_fs_import = false;
    scene.max_statements = crate::MAX_STATEMENTS;

    if !input_dir.is_dir() {
        return Ok(0);
    }
    // Quick check: if script never mentions load/import, skip scanning disk entirely.
    if !script.contains("load") && !script.contains("import") {
        return Ok(0);
    }

    let names = list_regular_files(input_dir)?;
    let mut total_loaded: u64 = 0;
    let mut count = 0usize;

    for name in names {
        let lower = name.to_ascii_lowercase();
        if !(lower.ends_with(".glb") || lower.ends_with(".obj") || lower.ends_with(".stl")) {
            continue;
        }
        if !script.contains(&name) {
            continue;
        }
        let path = input_dir.join(&name);
        let bytes = read_bounded_file(&path, MAX_INPUT_BYTES)?;
        let len = bytes.len() as u64;
        if total_loaded.saturating_add(len) > MAX_TOTAL_ASSETS_BYTES {
            return Err(format!(
                "preloaded input assets exceed {} byte cumulative budget",
                MAX_TOTAL_ASSETS_BYTES
            ));
        }
        total_loaded += len;

        let prefixed = format!("/inputs/{name}");
        if script.contains(&prefixed) {
            scene.insert_asset(prefixed, bytes.clone());
        }
        scene.insert_asset(name, bytes);
        count += 1;
    }

    Ok(count)
}

/// Writes a flat output artifact safely into `out_dir` (validating filename and blocking symlinks).
pub fn write_output_artifact(
    out_dir: &Path,
    filename: &str,
    format: &str,
    bytes: &[u8],
) -> Result<ArtifactMeta, String> {
    validate_safe_filename(filename)?;
    fs::create_dir_all(out_dir)
        .map_err(|e| format!("failed creating output_dir '{}': {e}", out_dir.display()))?;
    let target = out_dir.join(filename);
    if let Ok(meta) = fs::symlink_metadata(&target) {
        if meta.file_type().is_symlink() {
            return Err(format!("refusing to overwrite symlink '{filename}'"));
        }
    }
    fs::write(&target, bytes)
        .map_err(|e| format!("failed writing artifact '{filename}': {e}"))?;
    Ok(ArtifactMeta {
        name: filename.to_string(),
        format: format.to_string(),
        size_bytes: bytes.len(),
        sha256: sha256_prefixed(bytes),
    })
}
