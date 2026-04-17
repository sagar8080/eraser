use crate::ScanReport;
use std::fmt::Write as _;

pub fn format_human(report: &ScanReport) -> String {
    let mut out = String::new();
    writeln!(out, "Eraser {}", report.tool.version).ok();
    writeln!(out, "Findings: {}", report.findings.len()).ok();
    writeln!(out).ok();

    for f in &report.findings {
        writeln!(
            out,
            "[{}] {} ({:?}/{:?}) {}:{} {}",
            &f.commit_sha[..f.commit_sha.len().min(12)],
            f.path,
            f.category,
            f.severity,
            f.line,
            f.column,
            f.rule_id
        )
        .ok();
        writeln!(out, "  pack={} snippet={}", f.pack_id, f.redacted_snippet).ok();
        writeln!(out).ok();
    }

    out
}
