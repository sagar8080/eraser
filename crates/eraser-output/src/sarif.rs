use crate::ScanReport;
use eraser_rules::Severity;
use serde::Serialize;
use serde_json::{json, Value};

#[derive(Debug, Serialize)]
struct SarifLog {
    #[serde(rename = "$schema")]
    schema: &'static str,
    version: &'static str,
    runs: Vec<SarifRun>,
}

#[derive(Debug, Serialize)]
struct SarifRun {
    tool: SarifTool,
    results: Vec<SarifResult>,
}

#[derive(Debug, Serialize)]
struct SarifTool {
    driver: SarifDriver,
}

#[derive(Debug, Serialize)]
struct SarifDriver {
    name: &'static str,
    version: &'static str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    rules: Vec<SarifRule>,
}

#[derive(Debug, Serialize)]
struct SarifRule {
    id: String,
    short_description: SarifMessage,
    #[serde(skip_serializing_if = "Option::is_none")]
    full_description: Option<SarifMessage>,
    properties: SarifRuleProperties,
}

#[derive(Debug, Serialize)]
struct SarifMessage {
    text: String,
}

#[derive(Debug, Serialize)]
struct SarifRuleProperties {
    tags: Vec<String>,
    #[serde(rename = "security-severity")]
    security_severity: String,
    category: String,
}

#[derive(Debug, Serialize)]
struct SarifResult {
    rule_id: String,
    level: &'static str,
    message: SarifMessage,
    locations: Vec<SarifLocation>,
    partial_fingerprints: Value,
    properties: SarifResultProperties,
}

#[derive(Debug, Serialize)]
struct SarifLocation {
    physical_location: SarifPhysicalLocation,
}

#[derive(Debug, Serialize)]
struct SarifPhysicalLocation {
    artifact_location: SarifArtifactLocation,
    region: SarifRegion,
}

#[derive(Debug, Serialize)]
struct SarifArtifactLocation {
    uri: String,
}

#[derive(Debug, Serialize)]
struct SarifRegion {
    start_line: usize,
    start_column: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    snippet: Option<SarifArtifactContent>,
}

#[derive(Debug, Serialize)]
struct SarifArtifactContent {
    text: String,
}

#[derive(Debug, Serialize)]
struct SarifResultProperties {
    commit_sha: String,
    blob_oid: String,
    pack_id: String,
    category: String,
    severity: String,
    byte_start: usize,
    byte_end: usize,
}

pub fn format_sarif(report: &ScanReport) -> Result<String, serde_json::Error> {
    let mut rules_map: std::collections::BTreeMap<String, SarifRule> =
        std::collections::BTreeMap::new();

    for f in &report.findings {
        let rid = format!("{}/{}", f.pack_id, f.rule_id);
        rules_map.entry(rid.clone()).or_insert_with(|| SarifRule {
            id: rid.clone(),
            short_description: SarifMessage {
                text: f.description.clone().unwrap_or_else(|| f.rule_id.clone()),
            },
            full_description: f.description.clone().map(|t| SarifMessage { text: t }),
            properties: SarifRuleProperties {
                tags: f.tags.clone(),
                security_severity: severity_to_sarif_score(f.severity),
                category: format!("{:?}", f.category),
            },
        });
    }

    let mut results = Vec::new();
    for f in &report.findings {
        let rule_id = format!("{}/{}", f.pack_id, f.rule_id);
        results.push(SarifResult {
            rule_id: rule_id.clone(),
            level: severity_to_level(f.severity),
            message: SarifMessage {
                text: format!(
                    "{} match in {}@{}",
                    f.rule_id,
                    f.path,
                    &f.commit_sha[..f.commit_sha.len().min(12)]
                ),
            },
            locations: vec![SarifLocation {
                physical_location: SarifPhysicalLocation {
                    artifact_location: SarifArtifactLocation {
                        uri: f.path.clone(),
                    },
                    region: SarifRegion {
                        start_line: f.line,
                        start_column: f.column,
                        snippet: Some(SarifArtifactContent {
                            text: f.redacted_snippet.clone(),
                        }),
                    },
                },
            }],
            partial_fingerprints: json!({
                "primaryLocationLineHash": format!("{}:{}:{}", f.commit_sha, f.path, f.byte_start)
            }),
            properties: SarifResultProperties {
                commit_sha: f.commit_sha.clone(),
                blob_oid: f.blob_oid.clone(),
                pack_id: f.pack_id.clone(),
                category: format!("{:?}", f.category),
                severity: format!("{:?}", f.severity),
                byte_start: f.byte_start,
                byte_end: f.byte_end,
            },
        });
    }

    let log = SarifLog {
        schema: "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        version: "2.1.0",
        runs: vec![SarifRun {
            tool: SarifTool {
                driver: SarifDriver {
                    name: "eraser",
                    version: report.tool.version,
                    rules: rules_map.into_values().collect(),
                },
            },
            results,
        }],
    };

    serde_json::to_string_pretty(&log)
}

fn severity_to_level(sev: Severity) -> &'static str {
    match sev {
        Severity::Low => "note",
        Severity::Medium => "warning",
        Severity::High | Severity::Critical => "error",
    }
}

fn severity_to_sarif_score(sev: Severity) -> String {
    match sev {
        Severity::Low => "3.0".into(),
        Severity::Medium => "6.0".into(),
        Severity::High => "8.0".into(),
        Severity::Critical => "9.5".into(),
    }
}
