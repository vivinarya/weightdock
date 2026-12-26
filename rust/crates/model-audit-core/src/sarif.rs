//! SARIF 2.1.0 report export matching Python `model_audit.policy.sarif`.

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use serde_json::{json, Value};

use crate::error::AuditError;
use crate::models::{AuditReport, Severity};

const fn sarif_level(severity: Severity) -> &'static str {
    match severity {
        Severity::Info | Severity::Low => "note",
        Severity::Medium => "warning",
        Severity::High | Severity::Critical => "error",
    }
}

/// Converts an [`AuditReport`] to a SARIF 2.1.0 JSON document.
#[must_use]
pub fn to_sarif(report: &AuditReport) -> Value {
    let mut rules_map: BTreeMap<&str, Value> = BTreeMap::new();
    let mut results = Vec::with_capacity(report.findings.len());

    for f in &report.findings {
        let level = sarif_level(f.severity);
        rules_map.entry(f.rule_id.as_str()).or_insert_with(|| {
            json!({
                "id": f.rule_id,
                "shortDescription": { "text": f.title },
                "defaultConfiguration": { "level": level },
            })
        });

        let mut entry = json!({
            "ruleId": f.rule_id,
            "level": level,
            "message": { "text": format!("{}: {}", f.title, f.detail) },
            "properties": {
                "stage": f.stage,
                "metrics": f.metrics,
            },
        });
        if !f.artifact.is_empty() {
            if let Some(obj) = entry.as_object_mut() {
                obj.insert(
                    "locations".to_owned(),
                    json!([
                        {
                            "physicalLocation": {
                                "artifactLocation": { "uri": f.artifact }
                            }
                        }
                    ]),
                );
            }
        }
        results.push(entry);
    }

    let rules: Vec<Value> = rules_map.into_values().collect();
    json!({
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "model-audit",
                        "version": env!("CARGO_PKG_VERSION"),
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    })
}

/// Writes an [`AuditReport`] as pretty-printed SARIF 2.1.0 JSON, creating parent directories if needed.
///
/// # Errors
///
/// Returns [`AuditError::Io`] or [`AuditError::Json`] if writing or formatting fails.
pub fn write_sarif(report: &AuditReport, path: &Path) -> Result<(), AuditError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|e| AuditError::io(parent, e))?;
        }
    }
    let text = serde_json::to_string_pretty(&to_sarif(report))?;
    fs::write(path, text).map_err(|e| AuditError::io(path, e))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::models::{Finding, Stage1Summary};
    use crate::safetensors_io::tests::temp_dir;

    #[test]
    fn emits_valid_sarif_210() {
        let mut report = AuditReport::new(
            "/models/test".to_owned(),
            None,
            "ci".to_owned(),
            Stage1Summary::default(),
        );
        report.findings.push(Finding {
            rule_id: "STAGE1_PICKLE_UNSAFE_OPCODE".to_owned(),
            stage: 1,
            severity: Severity::Critical,
            title: "Dangerous pickle global".to_owned(),
            detail: "os.system referenced".to_owned(),
            artifact: "model.bin".to_owned(),
            metrics: BTreeMap::new(),
        });
        report.findings.push(Finding {
            rule_id: "STAGE1_NON_SAFETENSORS_ARCHIVE".to_owned(),
            stage: 1,
            severity: Severity::Medium,
            title: "Legacy pickle".to_owned(),
            detail: "use safetensors".to_owned(),
            artifact: "model.bin".to_owned(),
            metrics: BTreeMap::new(),
        });

        let sarif = to_sarif(&report);
        assert_eq!(sarif["version"], "2.1.0");
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["name"], "model-audit");
        assert_eq!(sarif["runs"][0]["tool"]["driver"]["rules"].as_array().unwrap().len(), 2);
        let results = sarif["runs"][0]["results"].as_array().unwrap();
        assert_eq!(results.len(), 2);
        assert_eq!(results[0]["level"], "error");
        assert_eq!(results[1]["level"], "warning");
        assert_eq!(
            results[0]["locations"][0]["physicalLocation"]["artifactLocation"]["uri"],
            "model.bin"
        );

        let dir = temp_dir("sarif_out");
        let out = dir.join("nested").join("report.sarif");
        write_sarif(&report, &out).expect("write sarif");
        let parsed: Value = serde_json::from_str(&fs::read_to_string(&out).unwrap()).unwrap();
        assert_eq!(parsed["version"], "2.1.0");
        let _ = fs::remove_dir_all(&dir);
    }
}
