use eraser_core::{finding_fingerprint, Finding};
use eraser_rules::{Category, Severity};

#[test]
fn fingerprint_is_stable() {
    let f = Finding {
        pack_id: "secrets".into(),
        rule_id: "github_pat_classic".into(),
        category: Category::Credential,
        severity: Severity::Critical,
        tags: vec![],
        description: None,
        commit_sha: "deadbeef".into(),
        path: "a.txt".into(),
        blob_oid: "cafebabe".into(),
        byte_start: 1,
        byte_end: 5,
        line: 1,
        column: 2,
        redacted_snippet: "ghp_***".into(),
        raw_match: None,
    };
    assert_eq!(finding_fingerprint(&f), finding_fingerprint(&f));
}
