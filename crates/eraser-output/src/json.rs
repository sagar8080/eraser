use crate::ScanReport;
use serde_json::Error;

pub fn format_json(report: &ScanReport) -> Result<String, Error> {
    serde_json::to_string_pretty(report)
}
