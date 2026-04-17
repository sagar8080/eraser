use crate::error::ScanError;
use crate::finding::Finding;
use eraser_rules::{Category, CompiledRule, RulesEngine, Severity};
use git2::{DiffOptions, Repository};
use std::collections::HashSet;
use std::path::Path;

type DedupeKey = (String, String, String, usize, usize);

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub only_packs: Option<Vec<String>>,
    pub except_packs: Option<Vec<String>>,
    pub min_severity: Option<Severity>,
    pub only_categories: Option<Vec<Category>>,
    pub dedupe_by_blob_match: bool,
    pub max_blob_bytes: u64,
    /// When true, include raw matched substrings in `Finding.raw_match` (dangerous to log/print).
    pub capture_raw_matches: bool,
}

impl Default for ScanOptions {
    fn default() -> Self {
        Self {
            only_packs: None,
            except_packs: None,
            min_severity: None,
            only_categories: None,
            dedupe_by_blob_match: true,
            max_blob_bytes: 2 * 1024 * 1024,
            capture_raw_matches: false,
        }
    }
}

pub fn scan_repository(
    repo_path: &Path,
    engine: &RulesEngine,
    options: ScanOptions,
) -> Result<Vec<Finding>, ScanError> {
    let repo = Repository::open(repo_path).map_err(|e| {
        if e.code() == git2::ErrorCode::NotFound {
            ScanError::NotARepo(repo_path.display().to_string())
        } else {
            ScanError::Git(e)
        }
    })?;

    let only = options.only_packs.as_deref();
    let except = options.except_packs.as_deref();
    let rules: Vec<&CompiledRule> = engine.filter_packs(only, except).collect();

    let mut revwalk = repo.revwalk()?;
    revwalk.set_sorting(git2::Sort::TOPOLOGICAL | git2::Sort::TIME)?;
    push_all_heads_and_remotes(&repo, &mut revwalk)?;

    let mut findings = Vec::new();
    let mut dedupe_keys: Option<HashSet<DedupeKey>> =
        options.dedupe_by_blob_match.then(HashSet::new);

    for oid in revwalk {
        let oid = oid?;
        let commit = repo.find_commit(oid)?;
        let tree = commit.tree()?;

        let parent_tree = if commit.parent_count() > 0 {
            Some(commit.parent(0)?.tree()?)
        } else {
            None
        };

        let mut diff_opts = DiffOptions::new();
        let diff =
            repo.diff_tree_to_tree(parent_tree.as_ref(), Some(&tree), Some(&mut diff_opts))?;

        diff.foreach(
            &mut |delta, _progress| {
                if matches!(
                    delta.status(),
                    git2::Delta::Deleted | git2::Delta::Conflicted
                ) {
                    return true;
                }

                let Some(path) = delta
                    .new_file()
                    .path()
                    .or_else(|| delta.old_file().path())
                    .and_then(|p| p.to_str())
                else {
                    return true;
                };

                let path_owned = path.to_string();

                if delta.new_file().is_binary() || delta.old_file().is_binary() {
                    return true;
                }

                let blob_id = delta.new_file().id();
                if blob_id.is_zero() {
                    return true;
                }

                let Ok(blob) = repo.find_blob(blob_id) else {
                    return true;
                };

                let data = blob.content();
                if data.len() as u64 > options.max_blob_bytes {
                    return true;
                }

                if looks_binary(data) {
                    return true;
                }

                let Ok(text) = std::str::from_utf8(data) else {
                    return true;
                };

                for rule in &rules {
                    if !severity_meets_min(rule.severity, options.min_severity) {
                        continue;
                    }
                    if let Some(cats) = &options.only_categories {
                        if !cats.is_empty() && !cats.contains(&rule.category) {
                            continue;
                        }
                    }
                    if !path_matches_rule(rule, path) {
                        continue;
                    }
                    if let Some(limit) = rule.max_blob_bytes {
                        if limit > 0 && (data.len() as u64) > limit {
                            continue;
                        }
                    }

                    for m in rule.regex.find_iter(text) {
                        let byte_start = m.start();
                        let byte_end = m.end();
                        if let Some(keys) = dedupe_keys.as_mut() {
                            let key = (
                                rule.pack_id.clone(),
                                rule.id.clone(),
                                blob_id.to_string(),
                                byte_start,
                                byte_end,
                            );
                            if !keys.insert(key) {
                                continue;
                            }
                        }

                        let (line, column) = byte_offset_to_line_col(text, byte_start);
                        let redacted = redact_snippet(text, byte_start, byte_end);
                        let raw_match = options.capture_raw_matches.then(|| {
                            text.get(byte_start..byte_end)
                                .unwrap_or_default()
                                .to_string()
                        });

                        findings.push(Finding {
                            pack_id: rule.pack_id.clone(),
                            rule_id: rule.id.clone(),
                            category: rule.category,
                            severity: rule.severity,
                            tags: rule.tags.clone(),
                            description: rule.description.clone(),
                            commit_sha: oid.to_string(),
                            path: path_owned.clone(),
                            blob_oid: blob_id.to_string(),
                            byte_start,
                            byte_end,
                            line,
                            column,
                            redacted_snippet: redacted,
                            raw_match,
                        });
                    }
                }

                true
            },
            None,
            None,
            None,
        )?;
    }

    findings.sort_by(|a, b| {
        a.commit_sha
            .cmp(&b.commit_sha)
            .then_with(|| a.path.cmp(&b.path))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
            .then_with(|| a.byte_start.cmp(&b.byte_start))
    });

    Ok(findings)
}

fn push_all_heads_and_remotes(
    repo: &Repository,
    revwalk: &mut git2::Revwalk<'_>,
) -> Result<(), git2::Error> {
    if let Ok(head) = repo.head() {
        if let Some(target) = head.target() {
            revwalk.push(target)?;
        }
    }

    for reference in repo.references()?.flatten() {
        let Some(name) = reference.name() else {
            continue;
        };
        if !(name.starts_with("refs/heads/")
            || name.starts_with("refs/remotes/")
            || name.starts_with("refs/tags/"))
        {
            continue;
        }
        if name.ends_with("/HEAD") && name.contains("refs/remotes/") {
            continue;
        }
        let Some(oid) = reference.target() else {
            continue;
        };
        let obj = repo.find_object(oid, None)?;
        if let Ok(commit) = obj.peel_to_commit() {
            revwalk.push(commit.id())?;
        }
    }

    Ok(())
}

fn path_matches_rule(rule: &CompiledRule, path: &str) -> bool {
    let normalized = normalize_repo_path(path);
    if !rule.include.is_match(&normalized) {
        return false;
    }
    if let Some(ex) = &rule.exclude {
        if ex.is_match(&normalized) {
            return false;
        }
    }
    true
}

fn normalize_repo_path(path: &str) -> String {
    path.replace('\\', "/")
}

fn looks_binary(data: &[u8]) -> bool {
    let sample_len = data.len().min(8000);
    data[..sample_len].contains(&0)
}

fn severity_meets_min(rule_sev: Severity, min: Option<Severity>) -> bool {
    let Some(min) = min else {
        return true;
    };
    rule_sev >= min
}

fn byte_offset_to_line_col(text: &str, byte_start: usize) -> (usize, usize) {
    let slice = &text[..byte_start.min(text.len())];
    let line = slice.bytes().filter(|b| *b == b'\n').count() + 1;
    let last_nl = slice.rfind('\n').map(|i| i + 1).unwrap_or(0);
    let column = slice[last_nl..].chars().count() + 1;
    (line, column)
}

fn redact_snippet(text: &str, start: usize, end: usize) -> String {
    let end = end.min(text.len());
    let start = start.min(end);
    let slice = &text[start..end];
    const MAX: usize = 120;
    if slice.chars().count() <= MAX {
        return redact_middle(slice, 6);
    }
    let mut out = String::new();
    let prefix: String = slice.chars().take(40).collect();
    let suffix: String = slice
        .chars()
        .rev()
        .take(40)
        .collect::<String>()
        .chars()
        .rev()
        .collect();
    out.push_str(&redact_middle(&prefix, 4));
    out.push_str("…[REDACTED]…");
    out.push_str(&redact_middle(&suffix, 4));
    out
}

fn redact_middle(s: &str, keep: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= keep * 2 + 3 {
        return s.to_string();
    }
    let mut out = String::new();
    out.extend(chars.iter().take(keep));
    out.push_str("***");
    out.extend(chars.iter().skip(chars.len().saturating_sub(keep)));
    out
}
