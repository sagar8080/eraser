use serde::{Deserialize, Serialize};

pub const SUPPORTED_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Category {
    Credential,
    MalwareIndicator,
    SuspiciousLeak,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RulepackYaml {
    pub schema_version: u32,
    pub id: String,
    #[serde(default)]
    pub version: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    pub rules: Vec<RuleYaml>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct RuleYaml {
    pub id: String,
    pub category: Category,
    pub severity: Severity,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub description: Option<String>,
    pub regex: String,
    /// Include globs; if empty, all paths match before excludes.
    #[serde(default)]
    pub paths_include: Vec<String>,
    /// Exclude globs applied after includes.
    #[serde(default)]
    pub paths_exclude: Vec<String>,
    /// Skip scanning blobs larger than this many bytes (0 = no limit).
    #[serde(default)]
    pub max_blob_bytes: Option<u64>,
}
