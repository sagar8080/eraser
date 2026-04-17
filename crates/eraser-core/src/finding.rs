use eraser_rules::{Category, Severity};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub struct Finding {
    pub pack_id: String,
    pub rule_id: String,
    pub category: Category,
    pub severity: Severity,
    pub tags: Vec<String>,
    pub description: Option<String>,
    pub commit_sha: String,
    pub path: String,
    pub blob_oid: String,
    pub byte_start: usize,
    pub byte_end: usize,
    pub line: usize,
    pub column: usize,
    pub redacted_snippet: String,
    /// Only populated when scanning with `capture_raw_matches` (e.g., guarded rewrite flows).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub raw_match: Option<String>,
}
