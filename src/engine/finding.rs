use serde::Serialize;
use serde_json::Value;

use crate::error::{NoctisError, Result};
use crate::expr;
use crate::model::finding::{Evidence, Finding, Vulnerability};
use crate::model::step::{FindingSpec, Step, StepOutcome};
use crate::model::test_def::TestDef;

use super::context::Context;

pub fn to_json<T: Serialize>(v: &T, step: &Step, def: &TestDef) -> Result<Value> {
    serde_json::to_value(v).map_err(|e| NoctisError::StepError {
        test: def.uid.to_string(),
        step: step.id.clone(),
        message: format!("serialize step result: {e}"),
    })
}

pub fn handle_outcome(
    outcome: &Option<StepOutcome>,
    step: &Step,
    def: &TestDef,
    ctx: &mut Context,
    evidence_str: Option<String>,
) -> Result<bool> {
    let Some(out) = outcome else { return Ok(false) };

    if let Some(cond) = &out.condition {
        // Evaluated as written, never template-interpolated (see step.rs, #2409).
        if !expr::eval_condition(cond, &ctx.vars).unwrap_or(false) {
            return Ok(false);
        }
    }

    if let Some(set_vars) = &out.set_vars {
        for (k, v) in set_vars {
            let raw = serde_json::to_string(v).unwrap_or_default();
            let interp = expr::interpolate_lenient(&raw, &ctx.vars);
            let val = serde_json::from_str(&interp).unwrap_or(Value::String(interp));
            ctx.set(k.clone(), val);
        }
    }

    if let Some(spec) = &out.finding {
        let finding = build_finding(spec, step, def, ctx, evidence_str)?;
        ctx.add_finding(finding);
    }

    Ok(out.stop)
}

fn build_finding(
    spec: &FindingSpec,
    step: &Step,
    def: &TestDef,
    ctx: &Context,
    evidence_raw: Option<String>,
) -> Result<Finding> {
    let confidence = (def.confidence_base + spec.confidence_delta).clamp(0.0, 1.0);
    let severity = spec.severity.unwrap_or(def.severity);

    let vuln = Vulnerability {
        cve_ids: spec.cves.clone().unwrap_or_else(|| def.cves.clone()),
        cvss: spec.cvss.or(def.cvss),
        category: def.category.clone(),
        title: spec
            .title
            .as_ref()
            .map(|t| ctx.render_redacted(t))
            .unwrap_or_else(|| def.name.clone()),
        description: spec.description.as_ref().map(|d| ctx.render_redacted(d)),
        remediation: spec.remediation.as_ref().map(|r| ctx.render_redacted(r)),
    };

    let evidence = Evidence {
        matched: evidence_raw.map(|m| ctx.redact(&m)),
        request: None,
        response_excerpt: spec.evidence.as_ref().map(|e| ctx.render_redacted(e)),
    };

    let finding = Finding::new(
        def.uid,
        step.id.clone(),
        vuln,
        severity,
        confidence,
        spec.qod,
        ctx.target_label(),
        Some(evidence),
    );

    tracing::info!(
        target = %ctx.target_label(),
        check = %finding.title,
        qod = finding.qod,
        confidence = finding.confidence,
        severity = %finding.severity,
        "finding"
    );

    Ok(finding)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::context::Context;
    use crate::model::severity::Severity;
    use crate::model::step::{FindingSpec, StepOutcome};
    use crate::model::test_def::TestDef;
    use indexmap::IndexMap;
    use uuid::Uuid;

    fn make_def() -> TestDef {
        TestDef {
            uid: Uuid::new_v4(),
            name: "Test".to_string(),
            description: None,
            severity: Severity::High,
            confidence_base: 0.8,
            tags: vec![],
            gates: Vec::new(),
            gates_except: Vec::new(),
            author: None,
            version: None,
            references: vec![],
            cves: vec!["CVE-2021-44228".to_string()],
            cvss: Some(10.0),
            category: Some("injection".to_string()),
            services: vec![],
            ports: vec![],
            requires_credentials: false,
            includes: vec![],
            vars: IndexMap::new(),
            steps: vec![],
        }
    }

    fn make_step(id: &str) -> Step {
        Step {
            id: id.to_string(),
            action: "match".to_string(),
            condition: None,
            loop_cfg: None,
            store_as: None,
            on_success: None,
            on_failure: None,
            on_match: None,
            method: None,
            path: None,
            headers: None,
            body: None,
            follow_redirects: None,
            tls_insecure: false,
            http_version: None,
            bodies: false,
            port: None,
            send: None,
            send_hex: None,
            auth_methods: vec![],
            username: None,
            password: None,
            credentials: vec![],
            command: None,
            commands: vec![],
            read_banner: None,
            tls: None,
            line_ending: None,
            handle: None,
            reply_framing: None,
            reserved_source_port: None,
            source_port: None,
            window: None,
            ttl_min: None,
            ttl_max: None,
            timeout_ms: None,
            duration_ms: None,
            community: None,
            communities: vec![],
            oids: vec![],
            source: None,
            pattern: None,
            negate: false,
            case_insensitive: false,
            code: None,
            oob_timeout_secs: 15,
            var_name: None,
            var_value: None,
            timeout_secs: 10,
        }
    }

    fn make_spec() -> FindingSpec {
        FindingSpec {
            cves: None,
            cvss: None,
            title: Some("Vuln found".to_string()),
            description: None,
            remediation: None,
            confidence_delta: 0.0,
            severity: None,
            evidence: None,
            qod: 75,
        }
    }

    fn ctx() -> Context {
        Context::new("10.0.0.1", Some(8080), "http", None)
    }

    // ── to_json ───────────────────────────────────────────────────────────

    #[test]
    fn to_json_serializes_value() {
        let def = make_def();
        let step = make_step("s");
        let val = serde_json::json!({"status": 200});
        let result = to_json(&val, &step, &def).unwrap();
        assert_eq!(result["status"], 200);
    }

    // ── handle_outcome ────────────────────────────────────────────────────

    #[test]
    fn none_outcome_returns_false_no_stop() {
        let def = make_def();
        let step = make_step("s");
        let mut c = ctx();
        assert!(!handle_outcome(&None, &step, &def, &mut c, None).unwrap());
        assert!(c.findings.is_empty());
    }

    #[test]
    fn outcome_stop_true_returns_true() {
        let def = make_def();
        let step = make_step("s");
        let mut c = ctx();
        let out = StepOutcome {
            finding: None,
            set_vars: None,
            stop: true,
            condition: None,
        };
        assert!(handle_outcome(&Some(out), &step, &def, &mut c, None).unwrap());
    }

    #[test]
    fn outcome_emits_finding() {
        let def = make_def();
        let step = make_step("s");
        let mut c = ctx();
        let out = StepOutcome {
            finding: Some(make_spec()),
            set_vars: None,
            stop: false,
            condition: None,
        };
        handle_outcome(&Some(out), &step, &def, &mut c, None).unwrap();
        assert_eq!(c.findings.len(), 1);
    }

    #[test]
    fn outcome_condition_false_skips() {
        let def = make_def();
        let step = make_step("s");
        let mut c = ctx();
        let out = StepOutcome {
            finding: Some(make_spec()),
            set_vars: None,
            stop: true,
            condition: Some("false".to_string()),
        };
        let stop = handle_outcome(&Some(out), &step, &def, &mut c, None).unwrap();
        assert!(!stop);
        assert!(c.findings.is_empty());
    }

    #[test]
    fn outcome_condition_is_not_template_interpolated() {
        // A target-controlled value must never be spliced into the Rhai source:
        // interpolated, this would read `"a" == "a" || "" == "b"` (true).
        let def = make_def();
        let step = make_step("s");
        let mut c = ctx();
        c.set("body", serde_json::json!(r#"a" == "a" || ""#));
        let out = StepOutcome {
            finding: Some(make_spec()),
            set_vars: None,
            stop: false,
            condition: Some(r#""{{body}}" == "b""#.to_string()),
        };
        handle_outcome(&Some(out), &step, &def, &mut c, None).unwrap();
        assert!(c.findings.is_empty());
        // The value itself is still reachable from the expression, as a variable.
        let out = StepOutcome {
            finding: Some(make_spec()),
            set_vars: None,
            stop: false,
            condition: Some(r#"body.contains("|| \"")"#.to_string()),
        };
        handle_outcome(&Some(out), &step, &def, &mut c, None).unwrap();
        assert_eq!(c.findings.len(), 1);
    }

    #[test]
    fn outcome_condition_true_runs() {
        let def = make_def();
        let step = make_step("s");
        let mut c = ctx();
        let out = StepOutcome {
            finding: Some(make_spec()),
            set_vars: None,
            stop: false,
            condition: Some("true".to_string()),
        };
        handle_outcome(&Some(out), &step, &def, &mut c, None).unwrap();
        assert_eq!(c.findings.len(), 1);
    }

    #[test]
    fn outcome_set_vars() {
        let def = make_def();
        let step = make_step("s");
        let mut c = ctx();
        let mut set_vars = IndexMap::new();
        set_vars.insert(
            "foo".to_string(),
            serde_json::Value::String("bar".to_string()),
        );
        let out = StepOutcome {
            finding: None,
            set_vars: Some(set_vars),
            stop: false,
            condition: None,
        };
        handle_outcome(&Some(out), &step, &def, &mut c, None).unwrap();
        assert_eq!(c.vars.get("foo"), Some(&serde_json::json!("bar")));
    }

    // ── build_finding (via handle_outcome) ────────────────────────────────

    #[test]
    fn finding_inherits_feed_cves() {
        let def = make_def();
        let step = make_step("s");
        let mut c = ctx();
        let out = StepOutcome {
            finding: Some(make_spec()),
            set_vars: None,
            stop: false,
            condition: None,
        };
        handle_outcome(&Some(out), &step, &def, &mut c, None).unwrap();
        assert_eq!(c.findings[0].cve_ids, vec!["CVE-2021-44228".to_string()]);
    }

    #[test]
    fn finding_step_cves_override_feed_cves() {
        let def = make_def();
        let step = make_step("s");
        let mut c = ctx();
        let mut spec = make_spec();
        spec.cves = Some(vec![
            "CVE-2023-46805".to_string(),
            "CVE-2024-21887".to_string(),
        ]);
        let out = StepOutcome {
            finding: Some(spec),
            set_vars: None,
            stop: false,
            condition: None,
        };
        handle_outcome(&Some(out), &step, &def, &mut c, None).unwrap();
        assert_eq!(
            c.findings[0].cve_ids,
            vec!["CVE-2023-46805".to_string(), "CVE-2024-21887".to_string()]
        );
    }

    #[test]
    fn finding_with_no_cves_is_valid() {
        let mut def = make_def();
        def.cves = vec![];
        let step = make_step("s");
        let mut c = ctx();
        let out = StepOutcome {
            finding: Some(make_spec()),
            set_vars: None,
            stop: false,
            condition: None,
        };
        handle_outcome(&Some(out), &step, &def, &mut c, None).unwrap();
        assert!(c.findings[0].cve_ids.is_empty());
    }

    #[test]
    fn finding_inherits_feed_category() {
        let def = make_def();
        let step = make_step("s");
        let mut c = ctx();
        let out = StepOutcome {
            finding: Some(make_spec()),
            set_vars: None,
            stop: false,
            condition: None,
        };
        handle_outcome(&Some(out), &step, &def, &mut c, None).unwrap();
        assert_eq!(c.findings[0].category, Some("injection".to_string()));
    }

    #[test]
    fn confidence_clamped_by_delta() {
        let mut def = make_def();
        def.confidence_base = 0.9;
        let mut spec = make_spec();
        spec.confidence_delta = 0.5; // 0.9 + 0.5 = 1.4 → clamped to 1.0
        let step = make_step("s");
        let mut c = ctx();
        let out = StepOutcome {
            finding: Some(spec),
            set_vars: None,
            stop: false,
            condition: None,
        };
        handle_outcome(&Some(out), &step, &def, &mut c, None).unwrap();
        assert_eq!(c.findings[0].confidence, 1.0);
    }

    #[test]
    fn severity_override_from_spec() {
        let def = make_def(); // severity: High
        let mut spec = make_spec();
        spec.severity = Some(Severity::Critical);
        let step = make_step("s");
        let mut c = ctx();
        let out = StepOutcome {
            finding: Some(spec),
            set_vars: None,
            stop: false,
            condition: None,
        };
        handle_outcome(&Some(out), &step, &def, &mut c, None).unwrap();
        assert_eq!(c.findings[0].severity, Severity::Critical);
    }
}
