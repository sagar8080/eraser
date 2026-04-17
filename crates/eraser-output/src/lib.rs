mod human;
mod json;
mod sarif;

pub use human::format_human;
pub use json::format_json;
pub use sarif::format_sarif;

use eraser_core::Finding;
use serde::Serialize;

#[derive(Debug, Clone, Serialize)]
pub struct ScanReport {
    pub schema_version: u32,
    pub tool: ToolInfo,
    pub findings: Vec<Finding>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ToolInfo {
    pub name: &'static str,
    pub version: &'static str,
}

impl ScanReport {
    pub fn new(findings: Vec<Finding>, tool_version: &'static str) -> Self {
        Self {
            schema_version: 1,
            tool: ToolInfo {
                name: "eraser",
                version: tool_version,
            },
            findings,
        }
    }
}
