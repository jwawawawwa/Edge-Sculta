//! Diagnostic evaluation for a disposable scene. Keep the same parser, scalar
//! environment, macros and work counters across top-level statements.
use super::{parser, tokenize, Scene, Tok};
use std::sync::Arc;

#[derive(Debug)]
pub struct PipeIssue {
    pub line: usize,
    pub col: usize,
    pub message: String,
}

#[derive(Debug, Default)]
pub struct PipeReport {
    pub issues: Vec<PipeIssue>,
    pub warnings: Vec<String>,
    pub invariant_failed: bool,
    pub timings: Vec<(String, f64)>,
}

// A pipe continuing on the next line belongs to the preceding expression.
// Recover an unmatched bracket when a new top-level assignment starts.
fn statements(src: &str, limit: usize) -> Vec<(usize, &str)> {
    let mut groups = Vec::new();
    let mut start = None;
    let mut offset = 0;
    let mut depth = 0i32;
    let mut continued = false;
    for (i, raw) in src.split_inclusive('\n').enumerate() {
        let mut quote = None;
        let mut end = raw.len();
        for (idx, c) in raw.char_indices() {
            if let Some(q) = quote {
                if c == q {
                    quote = None;
                }
            } else if c == '"' || c == '\'' {
                quote = Some(c);
            } else if c == '#' {
                end = idx;
                break;
            }
        }
        let code = raw[..end].trim();
        if !code.is_empty() {
            let assignment = code.split_once('=').is_some_and(|(lhs, _)| {
                !lhs.is_empty()
                    && lhs
                        .trim()
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'_')
            });
            if !code.starts_with('|') && (depth <= 0 && !continued || assignment && !continued) {
                if let Some((line, at)) = start.take() {
                    groups.push((line, &src[at..offset]));
                }
                if groups.len() > limit {
                    return groups;
                }
                depth = 0;
            }
            start.get_or_insert((i + 1, offset));
            quote = None;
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
    if let Some((line, at)) = start {
        groups.push((line, &src[at..]));
    }
    groups
}

pub fn eval_pipe_report(scene: &mut Scene, src: &str, profile: bool) -> PipeReport {
    let mut report = PipeReport::default();
    let mut p = parser(scene, Vec::new());
    let limit = if p.scene.max_statements == 0 {
        usize::MAX
    } else {
        p.scene.max_statements
    };
    for (line, chunk) in statements(src, limit) {
        if p.scene.max_statements > 0 && p.stmts >= p.scene.max_statements {
            report.issues.push(PipeIssue {
                line,
                col: 1,
                message: "script exceeds maximum statement limit".into(),
            });
            break;
        }
        let mut toks = match tokenize(chunk) {
            Ok(t) => t,
            Err(msg) => {
                let n = msg
                    .strip_prefix("line ")
                    .and_then(|s| s.split_once(':'))
                    .and_then(|s| s.0.parse::<usize>().ok())
                    .unwrap_or(1);
                let text = chunk.lines().nth(n - 1).unwrap_or("");
                let col = msg
                    .split('\'')
                    .nth(1)
                    .and_then(|bad| text.find(bad))
                    .map_or(1, |i| text[..i].chars().count() + 1);
                report.issues.push(PipeIssue {
                    line: line + n - 1,
                    col,
                    message: msg
                        .split_once(": ")
                        .map_or(msg.as_str(), |v| v.1)
                        .to_string(),
                });
                p.stmts += 1;
                continue;
            }
        };
        for (_, n) in &mut toks {
            *n += line - 1;
        }
        let placed = toks
            .windows(2)
            .position(|w| matches!(&w[0].0,Tok::Ident(name) if name=="at") && w[1].0 == Tok::Eq);
        if let Some(at) = placed {
            if toks[at..]
                .windows(2)
                .any(|w| w[0].0 == Tok::Pipe && matches!(&w[1].0, Tok::Ident(name) if name=="rot"))
            {
                report.warnings.push(format!("line {line}: rot after at rotates around the world origin. Use rot before move for local placement."));
            }
        }
        p.toks = Arc::from(toks);
        p.pos = 0;
        #[cfg(not(target_arch = "wasm32"))]
        let started = profile.then(std::time::Instant::now);
        if let Err(msg) = p.run() {
            let n = msg
                .strip_prefix("line ")
                .and_then(|s| s.split_once(':'))
                .and_then(|s| s.0.parse::<usize>().ok())
                .unwrap_or(line);
            let text = chunk.lines().nth(n.saturating_sub(line)).unwrap_or("");
            let token = msg
                .split_once(", got '")
                .and_then(|(_, rest)| rest.split('\'').next())
                .or_else(|| msg.split('\'').nth(1));
            let col = token.and_then(|s| text.find(s)).map_or_else(
                || text.chars().take_while(|c| c.is_whitespace()).count() + 1,
                |i| text[..i].chars().count() + 1,
            );
            report.issues.push(PipeIssue {
                line: n,
                col,
                message: msg,
            });
            report.invariant_failed |= p.invariant_err.take().is_some();
            p.depth = 0;
            p.bool_read_depth = 0;
            p.macro_depth = 0;
            p.pending_group = None;
            p.last_stmt_bare_selector = None;
            p.consumed_reads.clear();
            p.refined_reads.clear();
            p.current_target = None;
            p.last_fresh_certs = None;
            p.pos_pool.clear();
            p.kw_pool.clear();
        } else {
            #[cfg(not(target_arch = "wasm32"))]
            if let Some(t) = started {
                if let [(Tok::Ident(name), _), (Tok::Eq, _), ..] = &p.toks[..] {
                    report
                        .timings
                        .push((name.clone(), t.elapsed().as_secs_f64() * 1000.0));
                }
            }
        }
    }
    report
}
