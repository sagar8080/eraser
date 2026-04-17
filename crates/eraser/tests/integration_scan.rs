use assert_cmd::Command;
use eraser_core::{finding_fingerprint, Finding};
use std::fs;
use std::path::Path;
use std::process::Command as StdCommand;
use tempfile::TempDir;

fn git(args: &[&str], cwd: &Path) {
    let status = StdCommand::new("git")
        .args(args)
        .current_dir(cwd)
        .status()
        .expect("run git");
    assert!(status.success(), "git {args:?}");
}

fn init_repo_with_secret(dir: &Path) {
    git(&["init", "-q", "-b", "main"], dir);
    git(&["config", "user.email", "eraser-test@example.com"], dir);
    git(&["config", "user.name", "Eraser Test"], dir);

    let fake_pat = format!("ghp_{}", "a".repeat(36));
    fs::write(dir.join("leak.txt"), format!("token = \"{fake_pat}\"\n")).unwrap();
    git(&["add", "leak.txt"], dir);
    git(&["commit", "-m", "add leak"], dir);
}

#[test]
fn scan_detects_github_pat() {
    let dir = TempDir::new().unwrap();
    init_repo_with_secret(dir.path());

    let assert = Command::cargo_bin("eraser")
        .unwrap()
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "--format",
            "json",
            "--only-pack",
            "secrets",
        ])
        .assert()
        .failure();

    let stdout = String::from_utf8(assert.get_output().stdout.clone()).unwrap();
    assert!(stdout.contains("github_pat_classic"));
}

#[test]
fn json_output_is_deterministic_for_same_repo() {
    let dir = TempDir::new().unwrap();
    init_repo_with_secret(dir.path());

    let run = || {
        let assert = Command::cargo_bin("eraser")
            .unwrap()
            .args([
                "scan",
                dir.path().to_str().unwrap(),
                "--format",
                "json",
                "--only-pack",
                "secrets",
            ])
            .assert()
            .failure();
        String::from_utf8(assert.get_output().stdout.clone()).unwrap()
    };

    let a = run();
    let b = run();
    assert_eq!(a, b);
}

#[test]
fn verify_baseline_accepts_known_fingerprint() {
    let dir = TempDir::new().unwrap();
    init_repo_with_secret(dir.path());

    let assert = Command::cargo_bin("eraser")
        .unwrap()
        .args([
            "scan",
            dir.path().to_str().unwrap(),
            "--format",
            "json",
            "--only-pack",
            "secrets",
            "--only-category",
            "credential",
        ])
        .assert()
        .failure();

    let stdout = String::from_utf8(assert.get_output().stdout.clone()).unwrap();
    let v: serde_json::Value = serde_json::from_str(&stdout).unwrap();
    let findings: Vec<Finding> = serde_json::from_value(v["findings"].clone()).unwrap();
    let fps: Vec<String> = findings.iter().map(finding_fingerprint).collect();

    let baseline_path = dir.path().join("baseline.json");
    fs::write(
        &baseline_path,
        serde_json::json!({ "version": 1, "fingerprints": fps }).to_string(),
    )
    .unwrap();

    Command::cargo_bin("eraser")
        .unwrap()
        .args([
            "verify",
            dir.path().to_str().unwrap(),
            "--baseline",
            baseline_path.to_str().unwrap(),
            "--only-pack",
            "secrets",
            "--only-category",
            "credential",
        ])
        .assert()
        .success();
}

#[test]
fn rewrite_dry_run_does_not_require_git_filter_repo() {
    let dir = TempDir::new().unwrap();
    init_repo_with_secret(dir.path());

    Command::cargo_bin("eraser")
        .unwrap()
        .args(["rewrite", dir.path().to_str().unwrap()])
        .assert()
        .failure(); // findings exist -> exit 1
}
