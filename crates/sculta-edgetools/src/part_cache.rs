//! Stateless part-level SHA-256 hashing & incremental rebuild planner for Sculta-Pipe.
//!
//! Designed for zero-trust `readOnlyRoot: true` containers:
//! - Every `build`/`validate` emits deterministic `partHashes` (`sha256:<64hex>`).
//! - Callers may pass `prev_glb` (previous `model.glb` staged in `/inputs`) plus `prev_hashes`
//!   so unchanged parts are loaded directly from the GLB and only modified/dependent parts rebuild.

use crate::sha256::sha256_prefixed;
use std::collections::{BTreeMap, BTreeSet};

const PART_HASH_DOMAIN: &str = "sculta-part-v1";

#[derive(Debug, Clone)]
pub struct StmtChunk<'a> {
    pub text: &'a str,
    pub lhs: Option<String>,
    pub rhs: String,
    pub deps: Vec<String>,
    pub is_scalar_only: bool,
    pub is_env_directive: bool,
    pub is_nondet: bool,
    pub has_side_effect: bool,
    pub is_deleted_target: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct IncrementalPlan {
    /// Final deterministic SHA-256 hash per top-level assigned part/variable name.
    pub hashes: BTreeMap<String, String>,
    /// Names that can safely be reused from `prev_glb` if their hash matches and GLB contains them.
    pub eligible_reuse: BTreeSet<String>,
    /// Detected `units("...")` literal in the script, if any (used to rescale meters from GLB).
    pub detected_unit: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RewrittenScript {
    pub script: String,
    pub reused: Vec<String>,
    pub rebuilt: Vec<String>,
}

/// Splits a Sculta-Pipe script into top-level statement chunks, preserving `#` comments
/// and multi-line `|` continuations or open `(...)`/`[...]` expressions.
pub fn split_statements(src: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start: Option<usize> = None;
    let mut offset = 0usize;
    let mut depth = 0i32;
    let mut continued = false;

    for raw in src.split_inclusive('\n') {
        let code = strip_comment(raw).trim();
        if !code.is_empty() {
            let is_pipe_cont = code.starts_with('|');
            if !is_pipe_cont && depth <= 0 && !continued {
                if let Some(at) = start.take() {
                    out.push(&src[at..offset]);
                }
                depth = 0;
            }
            start.get_or_insert(offset);
            let mut quote: Option<char> = None;
            for c in code.chars() {
                if let Some(q) = quote {
                    if c == q {
                        quote = None;
                    }
                } else {
                    match c {
                        '"' | '\'' => quote = Some(c),
                        '(' | '[' => depth += 1,
                        ')' | ']' => depth -= 1,
                        _ => {}
                    }
                }
            }
            continued = code.ends_with([',', '(', '[', '\\']);
        }
        offset += raw.len();
    }
    if let Some(at) = start {
        out.push(&src[at..]);
    }
    out
}

fn strip_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    for (idx, c) in line.char_indices() {
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
        } else if c == '"' || c == '\'' {
            quote = Some(c);
        } else if c == '#' {
            return &line[..idx];
        }
    }
    line
}

fn normalize_code(chunk: &str) -> String {
    let mut norm = String::with_capacity(chunk.len());
    let mut prev_ws = false;
    for raw_line in chunk.lines() {
        let code = strip_comment(raw_line).trim();
        if code.is_empty() {
            continue;
        }
        let mut quote: Option<char> = None;
        for c in code.chars() {
            if let Some(q) = quote {
                norm.push(c);
                if c == q {
                    quote = None;
                }
            } else if c == '"' || c == '\'' {
                quote = Some(c);
                prev_ws = false;
                norm.push(c);
            } else if c.is_whitespace() {
                if !prev_ws && !norm.is_empty() {
                    norm.push(' ');
                    prev_ws = true;
                }
            } else {
                prev_ws = false;
                norm.push(c);
            }
        }
        if !norm.ends_with('\n') {
            norm.push('\n');
            prev_ws = true;
        }
    }
    norm.trim().to_string()
}

fn split_assignment(norm: &str) -> Option<(&str, &str)> {
    let bytes = norm.as_bytes();
    let mut i = 0;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
        i += 1;
    }
    if i == 0 {
        return None;
    }
    let lhs = &norm[..i];
    if matches!(lhs, "def" | "if" | "for" | "in" | "and" | "or" | "not") {
        return None;
    }
    let mut j = i;
    while j < bytes.len() && bytes[j].is_ascii_whitespace() {
        j += 1;
    }
    if j < bytes.len() && bytes[j] == b'=' && bytes.get(j + 1) != Some(&b'=') {
        Some((lhs, norm[j + 1..].trim()))
    } else {
        None
    }
}

fn extract_idents(expr: &str) -> Vec<String> {
    let mut idents = Vec::new();
    let mut seen = BTreeSet::new();
    let chars: Vec<(usize, char)> = expr.char_indices().collect();
    let mut k = 0;
    let mut quote: Option<char> = None;
    while k < chars.len() {
        let (_, c) = chars[k];
        if let Some(q) = quote {
            if c == q {
                quote = None;
            }
            k += 1;
            continue;
        }
        if c == '"' || c == '\'' {
            quote = Some(c);
            k += 1;
            continue;
        }
        if c.is_ascii_alphabetic() || c == '_' {
            let start = chars[k].0;
            k += 1;
            while k < chars.len() && (chars[k].1.is_ascii_alphanumeric() || chars[k].1 == '_') {
                k += 1;
            }
            let end = chars.get(k).map_or(expr.len(), |(idx, _)| *idx);
            let id = &expr[start..end];
            if seen.insert(id) {
                idents.push(id.to_string());
            }
        } else {
            k += 1;
        }
    }
    idents
}

fn parse_unit_literal(norm: &str) -> Option<String> {
    let rest = norm
        .strip_prefix("units(")
        .or_else(|| norm.strip_prefix("unit("))?;
    let trimmed = rest.trim_start();
    let quote = trimmed.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let after = &trimmed[1..];
    let end = after.find(quote)?;
    Some(after[..end].trim().to_ascii_lowercase())
}

fn is_probably_scalar_expr(rhs: &str) -> bool {
    let mesh_keywords = [
        "box(", "cyl(", "cylinder(", "prism(", "cone(", "frustum(", "sphere(", "icosphere(",
        "ellipsoid(", "capsule(", "torus(", "revolve(", "arc_tube(", "tube(", "extrude2d(",
        "extrude_x(", "extrude_y(", "pipe(", "hollow_cyl(", "loft(", "loft_x(", "loft_y(",
        "sheet(", "facets(", "thread(", "helix(", "sweep(", "text3d(", "text(", "gear(",
        "bevel_gear(", "worm(", "heightfield(", "conform(", "load(", "import(", "load_solid(",
        "hull(", "merge(", "inst(", "instance(", "nurbs_surface(", "offset(", "box_uv(",
    ];
    if rhs.contains('|') {
        return false;
    }
    !mesh_keywords.iter().any(|kw| rhs.contains(kw))
        && rhs.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(b, b'_' | b'.' | b'+' | b'-' | b'*' | b'/' | b'%' | b'(' | b')' | b' ' | b'<' | b'>' | b'=' | b'!')
        })
}

/// Computes deterministic per-part SHA-256 hashes from a Sculta-Pipe script.
pub fn analyze_script<'a>(src: &'a str, explicit_unit: Option<&str>) -> (Vec<StmtChunk<'a>>, IncrementalPlan) {
    let raw_stmts = split_statements(src);
    let mut chunks = Vec::with_capacity(raw_stmts.len());
    let mut assign_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut deleted: BTreeSet<String> = BTreeSet::new();
    let mut plan = IncrementalPlan {
        detected_unit: explicit_unit.map(|s| s.to_ascii_lowercase()),
        ..Default::default()
    };

    let mut env_acc = format!("{PART_HASH_DOMAIN}\0{}", explicit_unit.unwrap_or("default"));
    let mut env_hash = sha256_prefixed(env_acc.as_bytes());
    let mut binding_hashes: BTreeMap<String, String> = BTreeMap::new();

    for text in raw_stmts {
        let norm = normalize_code(text);
        if norm.is_empty() {
            continue;
        }
        if let Some(u) = parse_unit_literal(&norm) {
            plan.detected_unit = Some(u);
        }
        let is_env_directive = norm.starts_with("def ")
            || norm.starts_with("units(")
            || norm.starts_with("unit(")
            || norm.starts_with("chord_tol(")
            || norm.starts_with("include(")
            || norm.starts_with("rollback(")
            || norm.starts_with("undo(")
            || norm.starts_with("checkpoint(");
        let is_deleted_target = norm
            .strip_prefix("del(")
            .or_else(|| norm.strip_prefix("remove("))
            .and_then(|s| {
                let s = s.trim_start();
                let q = s.chars().next()?;
                if q != '"' && q != '\'' {
                    return None;
                }
                let end = s[1..].find(q)?;
                Some(s[1..1 + end].to_string())
            });
        let has_side_effect = norm.contains("mirror_copy(") || norm.contains("assert_");
        let is_nondet = norm.contains("rand(");

        if is_env_directive {
            env_acc.push('\0');
            env_acc.push_str(&norm);
            env_hash = sha256_prefixed(env_acc.as_bytes());
        }
        if let Some(ref target) = is_deleted_target {
            deleted.insert(target.clone());
            binding_hashes.remove(target);
            plan.hashes.remove(target);
        }

        if let Some((lhs, rhs)) = split_assignment(&norm) {
            let deps = extract_idents(rhs);
            let is_scalar = is_probably_scalar_expr(rhs);
            *assign_counts.entry(lhs.to_string()).or_insert(0) += 1;

            let mut hash_input = String::with_capacity(norm.len() + 128);
            hash_input.push_str(&env_hash);
            hash_input.push('\0');
            hash_input.push_str(lhs);
            hash_input.push('=');
            hash_input.push_str(rhs);
            for d in &deps {
                if let Some(dh) = binding_hashes.get(d) {
                    hash_input.push('\0');
                    hash_input.push_str(d);
                    hash_input.push('=');
                    hash_input.push_str(dh);
                }
            }
            let h = sha256_prefixed(hash_input.as_bytes());
            binding_hashes.insert(lhs.to_string(), h.clone());
            if !lhs.starts_with('_') && !is_scalar {
                plan.hashes.insert(lhs.to_string(), h);
            }
            chunks.push(StmtChunk {
                text,
                lhs: Some(lhs.to_string()),
                rhs: rhs.to_string(),
                deps,
                is_scalar_only: is_scalar,
                is_env_directive,
                is_nondet,
                has_side_effect,
                is_deleted_target,
            });
        } else {
            chunks.push(StmtChunk {
                text,
                lhs: None,
                rhs: String::new(),
                deps: Vec::new(),
                is_scalar_only: false,
                is_env_directive,
                is_nondet,
                has_side_effect,
                is_deleted_target,
            });
        }
    }

    // Only reuse single-assignment, non-local, non-deleted, deterministic, side-effect-free mesh parts.
    let mut mirror_parents: BTreeSet<String> = BTreeSet::new();
    for c in &chunks {
        if c.has_side_effect && c.text.contains("mirror_copy") {
            let norm = normalize_code(c.text);
            if let Some((head, _)) = norm.split_once('|') {
                mirror_parents.insert(head.trim().to_string());
            }
        }
    }

    for c in &chunks {
        if let Some(name) = c.lhs.as_deref() {
            if !name.starts_with('_')
                && !c.is_scalar_only
                && !c.is_nondet
                && !c.has_side_effect
                && assign_counts.get(name).copied() == Some(1)
                && !deleted.contains(name)
                && !mirror_parents.contains(name)
                && plan.hashes.contains_key(name)
            {
                plan.eligible_reuse.insert(name.to_string());
            }
        }
    }

    (chunks, plan)
}

/// Rewrites the script to skip assignments whose part is already injected into `scene`
/// from `prev_glb`, preserving all scalars, directives, assertions, and dirty parts.
pub fn rewrite_for_reuse(
    chunks: &[StmtChunk<'_>],
    plan: &IncrementalPlan,
    reused_set: &BTreeSet<String>,
) -> RewrittenScript {
    let mut script = String::new();
    let mut reused = Vec::new();
    let mut rebuilt = Vec::new();

    for c in chunks {
        if let Some(name) = c.lhs.as_deref() {
            if !name.starts_with('_') && !c.is_scalar_only && plan.hashes.contains_key(name) {
                if reused_set.contains(name) {
                    reused.push(name.to_string());
                    script.push_str("# [part-cache hit: ");
                    script.push_str(name);
                    script.push_str("]\n");
                    continue;
                }
                rebuilt.push(name.to_string());
            }
        }
        script.push_str(c.text);
        if !script.ends_with('\n') {
            script.push('\n');
        }
    }

    RewrittenScript {
        script,
        reused,
        rebuilt,
    }
}
