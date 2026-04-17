use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use eraser_core::{finding_fingerprint, scan_repository, ScanOptions};
use eraser_output::{format_human, format_json, format_sarif, ScanReport};
use eraser_rules::{load_pack_from_str, Category, RulesEngine, Severity};
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Parser, Debug)]
#[command(
    name = "eraser",
    version,
    about = "Scan git history for secrets, malware indicators, and suspicious leaks."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Scan a git repository's history for matches.
    Scan {
        /// Path to repository (directory containing `.git` or a bare repo).
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Output format.
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        format: OutputFormat,

        /// Only load these pack ids (repeatable).
        #[arg(long = "only-pack", value_name = "PACK_ID")]
        only_pack: Vec<String>,

        /// Exclude these pack ids (repeatable).
        #[arg(long = "except-pack", value_name = "PACK_ID")]
        except_pack: Vec<String>,

        /// Minimum severity to report.
        #[arg(long, value_enum)]
        min_severity: Option<SeverityArg>,

        /// Only these categories (repeatable): credential, malware_indicator, suspicious_leak
        #[arg(long = "only-category", value_name = "CATEGORY")]
        only_category: Vec<String>,

        /// Disable cross-history dedupe (report repeated blob matches per commit).
        #[arg(long)]
        no_dedupe: bool,

        /// Additional rule pack YAML files to merge in after built-ins.
        #[arg(long = "rules-file", value_name = "PATH")]
        rules_file: Vec<PathBuf>,

        /// Maximum blob size to scan (bytes).
        #[arg(long, default_value_t = 2 * 1024 * 1024)]
        max_blob_bytes: u64,

        /// Include raw matched substrings in machine output (dangerous; avoid in CI logs).
        #[arg(long)]
        reveal: bool,
    },
    /// Fail if any finding is not listed in the baseline fingerprints file.
    Verify {
        #[arg(default_value = ".")]
        path: PathBuf,

        /// Baseline JSON file containing accepted fingerprints.
        #[arg(long)]
        baseline: PathBuf,

        #[arg(long = "only-pack", value_name = "PACK_ID")]
        only_pack: Vec<String>,

        #[arg(long = "except-pack", value_name = "PACK_ID")]
        except_pack: Vec<String>,

        #[arg(long, value_enum)]
        min_severity: Option<SeverityArg>,

        #[arg(long = "only-category", value_name = "CATEGORY")]
        only_category: Vec<String>,

        #[arg(long)]
        no_dedupe: bool,

        #[arg(long = "rules-file", value_name = "PATH")]
        rules_file: Vec<PathBuf>,

        #[arg(long, default_value_t = 2 * 1024 * 1024)]
        max_blob_bytes: u64,
    },
    /// Plan or apply git history rewrite using git-filter-repo (dangerous).
    Rewrite {
        #[arg(default_value = ".")]
        path: PathBuf,

        #[arg(long = "only-pack", value_name = "PACK_ID")]
        only_pack: Vec<String>,

        #[arg(long = "except-pack", value_name = "PACK_ID")]
        except_pack: Vec<String>,

        #[arg(long, value_enum)]
        min_severity: Option<SeverityArg>,

        #[arg(long = "only-category", value_name = "CATEGORY")]
        only_category: Vec<String>,

        #[arg(long = "rules-file", value_name = "PATH")]
        rules_file: Vec<PathBuf>,

        /// Actually emit commands (still requires explicit acknowledgement for apply).
        #[arg(long)]
        apply: bool,

        /// Required with `--apply` to acknowledge destructive history rewrite.
        #[arg(long)]
        acknowledge_dangerous_history_rewrite: bool,

        /// Allow dirty working tree (not recommended).
        #[arg(long)]
        allow_dirty: bool,
    },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
enum OutputFormat {
    Human,
    Json,
    Sarif,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, clap::ValueEnum)]
enum SeverityArg {
    Low,
    Medium,
    High,
    Critical,
}

impl From<SeverityArg> for Severity {
    fn from(value: SeverityArg) -> Self {
        match value {
            SeverityArg::Low => Severity::Low,
            SeverityArg::Medium => Severity::Medium,
            SeverityArg::High => Severity::High,
            SeverityArg::Critical => Severity::Critical,
        }
    }
}

fn parse_categories(raw: &[String]) -> Result<Option<Vec<Category>>> {
    if raw.is_empty() {
        return Ok(None);
    }
    let mut out = Vec::new();
    for s in raw {
        let c = match s.as_str() {
            "credential" | "credentials" => Category::Credential,
            "malware_indicator" | "malware" => Category::MalwareIndicator,
            "suspicious_leak" | "exfil" => Category::SuspiciousLeak,
            other => bail!("unknown category `{other}`"),
        };
        out.push(c);
    }
    Ok(Some(out))
}

fn load_engine(extra_rules: &[PathBuf]) -> Result<RulesEngine> {
    let mut packs = eraser_rules::load_default_builtin_packs()?;
    for p in extra_rules {
        let txt =
            fs::read_to_string(p).with_context(|| format!("read rules file {}", p.display()))?;
        packs.push(
            load_pack_from_str(&txt)
                .with_context(|| format!("parse rules file {}", p.display()))?,
        );
    }
    Ok(RulesEngine::from_packs(packs))
}

fn scan_options(
    only_pack: Vec<String>,
    except_pack: Vec<String>,
    min_severity: Option<SeverityArg>,
    only_category: Vec<String>,
    no_dedupe: bool,
    max_blob_bytes: u64,
    capture_raw_matches: bool,
) -> Result<ScanOptions> {
    Ok(ScanOptions {
        only_packs: if only_pack.is_empty() {
            None
        } else {
            Some(only_pack)
        },
        except_packs: if except_pack.is_empty() {
            None
        } else {
            Some(except_pack)
        },
        min_severity: min_severity.map(Into::into),
        only_categories: parse_categories(&only_category)?,
        dedupe_by_blob_match: !no_dedupe,
        max_blob_bytes,
        capture_raw_matches,
    })
}

fn exit_code_for_findings(count: usize) -> i32 {
    if count == 0 {
        0
    } else {
        1
    }
}

fn ensure_repo_clean(repo_path: &Path, allow_dirty: bool) -> Result<()> {
    if allow_dirty {
        return Ok(());
    }
    let repo = git2::Repository::open(repo_path).context("open repository for status check")?;
    let mut opts = git2::StatusOptions::new();
    opts.include_untracked(true);
    let statuses = repo.statuses(Some(&mut opts)).context("read git status")?;
    if !statuses.is_empty() {
        bail!(
            "working tree is not clean; commit/stash changes or pass `--allow-dirty` (dangerous)"
        );
    }
    Ok(())
}

fn find_git_filter_repo() -> Option<PathBuf> {
    which_simple("git-filter-repo")
}

fn which_simple(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|paths| {
        std::env::split_paths(&paths).find_map(|dir| {
            let candidate = dir.join(name);
            if candidate.is_file() {
                Some(candidate)
            } else {
                #[cfg(windows)]
                {
                    let candidate_exe = dir.join(format!("{name}.exe"));
                    if candidate_exe.is_file() {
                        return Some(candidate_exe);
                    }
                }
                None
            }
        })
    })
}

fn main() -> Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_target(false)
        .compact()
        .try_init();

    let cli = Cli::parse();
    match cli.command {
        Commands::Scan {
            path,
            format,
            only_pack,
            except_pack,
            min_severity,
            only_category,
            no_dedupe,
            rules_file,
            max_blob_bytes,
            reveal,
        } => {
            if reveal && matches!(format, OutputFormat::Human) {
                eprintln!("warning: `--reveal` only affects JSON/SARIF output (human output stays redacted)");
            }
            let engine = load_engine(&rules_file)?;
            let opts = scan_options(
                only_pack,
                except_pack,
                min_severity,
                only_category,
                no_dedupe,
                max_blob_bytes,
                reveal,
            )?;
            let findings = scan_repository(&path, &engine, opts).context("scan repository")?;
            let report = ScanReport::new(findings, env!("CARGO_PKG_VERSION"));
            match format {
                OutputFormat::Human => print!("{}", format_human(&report)),
                OutputFormat::Json => println!("{}", format_json(&report)?),
                OutputFormat::Sarif => println!("{}", format_sarif(&report)?),
            }
            std::process::exit(exit_code_for_findings(report.findings.len()));
        }
        Commands::Verify {
            path,
            baseline,
            only_pack,
            except_pack,
            min_severity,
            only_category,
            no_dedupe,
            rules_file,
            max_blob_bytes,
        } => {
            let raw = fs::read_to_string(&baseline).context("read baseline file")?;
            let baseline: BaselineFile =
                serde_json::from_str(&raw).context("parse baseline JSON")?;
            let allowed: std::collections::HashSet<String> =
                baseline.fingerprints.into_iter().collect();

            let engine = load_engine(&rules_file)?;
            let opts = scan_options(
                only_pack,
                except_pack,
                min_severity,
                only_category,
                no_dedupe,
                max_blob_bytes,
                false,
            )?;
            let findings = scan_repository(&path, &engine, opts).context("scan repository")?;

            let mut unexpected = Vec::new();
            for f in &findings {
                let fp = finding_fingerprint(f);
                if !allowed.contains(&fp) {
                    unexpected.push((fp, f.clone()));
                }
            }

            if unexpected.is_empty() {
                println!("verify ok ({} findings, all baselined)", findings.len());
                std::process::exit(0);
            }

            eprintln!(
                "verify failed: {} new or changed findings",
                unexpected.len()
            );
            let report = ScanReport::new(
                unexpected.iter().map(|(_, f)| f.clone()).collect(),
                env!("CARGO_PKG_VERSION"),
            );
            eprintln!("{}", format_human(&report));
            std::process::exit(1);
        }
        Commands::Rewrite {
            path,
            only_pack,
            except_pack,
            min_severity,
            only_category,
            rules_file,
            apply,
            acknowledge_dangerous_history_rewrite,
            allow_dirty,
        } => {
            if apply && !acknowledge_dangerous_history_rewrite {
                bail!("`--apply` requires `--acknowledge-dangerous-history-rewrite`");
            }

            ensure_repo_clean(&path, allow_dirty).context("rewrite safety check")?;

            let engine = load_engine(&rules_file)?;
            let opts = scan_options(
                only_pack.clone(),
                except_pack.clone(),
                min_severity,
                only_category.clone(),
                false,
                2 * 1024 * 1024,
                false,
            )?;
            let findings = scan_repository(&path, &engine, opts).context("scan repository")?;

            let filter_repo = find_git_filter_repo();
            if apply && filter_repo.is_none() {
                bail!("git-filter-repo not found in PATH; install https://github.com/newren/git-filter-repo");
            }

            let replace_path = path.join(".eraser-replace-text.txt");
            let mut lines: Vec<String> = Vec::new();
            if apply {
                let opts_plain = scan_options(
                    only_pack,
                    except_pack,
                    min_severity,
                    only_category,
                    false,
                    2 * 1024 * 1024,
                    true,
                )?;
                let findings_plain = scan_repository(&path, &engine, opts_plain)
                    .context("rescan repository for rewrite")?;
                for f in &findings_plain {
                    if f.category != Category::Credential {
                        continue;
                    }
                    if let Some(text) = f.raw_match.as_ref() {
                        if text.len() < 4 {
                            continue;
                        }
                        lines.push(format!("{text}==>ERASER_REDACTED"));
                    }
                }
            }
            lines.sort();
            lines.dedup();

            if let Some(p) = &filter_repo {
                println!("Detected git-filter-repo: {}", p.display());
            } else {
                println!("git-filter-repo not detected in PATH (dry-run only; install for apply).");
            }
            println!("Planned replace-text entries: {}", lines.len());
            println!();
            println!("NOTE: This is a blunt instrument. Rotate/revoke secrets first.");
            println!("NOTE: git-filter-repo requires a fresh clone on all collaborators after force-push.");
            println!();

            if !apply {
                println!("Dry run. Re-run with:");
                println!(
                    "  eraser rewrite --apply --acknowledge-dangerous-history-rewrite {}",
                    path.display()
                );
                println!();
                println!(
                    "Suggested git-filter-repo invocation (review/edit the replace file first):"
                );
                println!(
                    "  git filter-repo --force --replace-text {}",
                    replace_path.display()
                );
                std::process::exit(exit_code_for_findings(findings.len()));
            }

            fs::write(&replace_path, lines.join("\n") + "\n")
                .with_context(|| format!("write {}", replace_path.display()))?;

            println!("Wrote {}", replace_path.display());
            println!("Next (manual) steps:");
            println!("  1) Review the replace-text file carefully (false positives will corrupt history).");
            println!("  2) Run:");
            println!(
                "       git filter-repo --force --replace-text {}",
                replace_path.display()
            );
            println!("  3) Force-push rewritten branches and notify collaborators.");
            std::process::exit(exit_code_for_findings(findings.len()));
        }
    }
}

#[derive(serde::Deserialize)]
struct BaselineFile {
    fingerprints: Vec<String>,
}
