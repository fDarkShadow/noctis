use regex::RegexBuilder;
use serde_json::Value;

use crate::checks::MatchResult;
use crate::engine::context::Context;
use crate::engine::finding::{handle_outcome, to_json};
use crate::error::{NoctisError, Result};
use crate::expr;
use crate::model::step::Step;
use crate::model::test_def::TestDef;

pub fn run_match(step: &Step, def: &TestDef, ctx: &mut Context) -> Result<bool> {
    let source_key = step
        .source
        .as_deref()
        .ok_or_else(|| NoctisError::MissingField {
            field: "source",
            action: "match",
            step: step.id.clone(),
        })?;
    let pattern = step
        .pattern
        .as_deref()
        .ok_or_else(|| NoctisError::MissingField {
            field: "pattern",
            action: "match",
            step: step.id.clone(),
        })?;

    let source_val = expr::interpolate_lenient(&format!("{{{{{source_key}}}}}"), &ctx.vars);

    let re = RegexBuilder::new(pattern)
        .case_insensitive(step.case_insensitive)
        .build()
        .map_err(NoctisError::Regex)?;

    let matched = re.is_match(&source_val);
    let captures: Vec<String> = re
        .captures(&source_val)
        .map(|c| {
            c.iter()
                .skip(1)
                .filter_map(|m| m.map(|m| m.as_str().to_string()))
                .collect()
        })
        .unwrap_or_default();

    let result = MatchResult { matched, captures };
    let effective_match = if step.negate { !matched } else { matched };

    if let Some(key) = &step.store_as {
        ctx.set(key.clone(), to_json(&result, step, def)?);
    }

    if effective_match {
        let evidence = if matched { Some(source_val) } else { None };
        handle_outcome(&step.on_match, step, def, ctx, evidence)
    } else {
        handle_outcome(&step.on_failure, step, def, ctx, None)
    }
}

pub fn run_script(step: &Step, def: &TestDef, ctx: &mut Context) -> Result<bool> {
    let code = step
        .code
        .as_deref()
        .ok_or_else(|| NoctisError::MissingField {
            field: "code",
            action: "script",
            step: step.id.clone(),
        })?;

    let result = match expr::eval_script(code, &mut ctx.vars, &step.id) {
        Ok(result) => result,
        // Nothing to compute from: skip the step, like a `condition:` that reads
        // the same missing result. A detector keeps the error, which counts as
        // "present" (see `Runner::wanted`).
        Err(NoctisError::ExprError { message, .. })
            if def.gates.is_empty() && reads_missing_result(&message, step, def) =>
        {
            tracing::debug!(step = %step.id, "{message} — no result to read, step skipped");
            return Ok(false);
        }
        Err(e) => return Err(e),
    };
    if let Some(key) = &step.store_as {
        ctx.set(key.clone(), result);
    }
    Ok(false)
}

/// `true` when a script failed on a variable that an earlier step stores and that is
/// not there: the request got no reply (port closed, timeout…) or the step was
/// skipped by its `condition:`. Any other unknown name is a mistake in the feed.
fn reads_missing_result(message: &str, step: &Step, def: &TestDef) -> bool {
    let Some(name) = message
        .strip_prefix("Variable not found: ")
        .and_then(|rest| rest.split_whitespace().next())
    else {
        return false;
    };
    def.steps
        .iter()
        .take_while(|s| !std::ptr::eq(*s, step))
        .any(|s| s.store_as.as_deref() == Some(name))
}

pub fn run_set_var(step: &Step, ctx: &mut Context) -> Result<bool> {
    let name = step
        .var_name
        .as_deref()
        .ok_or_else(|| NoctisError::MissingField {
            field: "var_name",
            action: "set_var",
            step: step.id.clone(),
        })?;

    let val = match &step.var_value {
        Some(v) => {
            let s = serde_json::to_string(v).unwrap_or_default();
            let interp = expr::interpolate_lenient(&s, &ctx.vars);
            serde_json::from_str(&interp).unwrap_or(Value::String(interp))
        }
        None => Value::Null,
    };

    ctx.set(name.to_string(), val);
    Ok(false)
}

/// `sleep` — pause the test for `duration_ms` milliseconds (capped at 60s to
/// bound runaway feeds). Useful for write-then-read propagation gaps.
pub async fn run_sleep(step: &Step, _ctx: &mut Context) -> Result<bool> {
    const MAX_SLEEP_MS: u64 = 60_000;
    let ms = step.duration_ms.unwrap_or(0).min(MAX_SLEEP_MS);
    tokio::time::sleep(std::time::Duration::from_millis(ms)).await;
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A feed whose `control` request got no reply, then a script reading it.
    fn run(code: &str, gates: &[&str]) -> Result<bool> {
        let def: TestDef = serde_json::from_value(serde_json::json!({
            "uid": "00000000-0000-4000-8000-000000000000",
            "name": "t",
            "severity": "info",
            "version": "1",
            "gates": gates,
            "steps": [
                {"id": "control", "action": "http_request", "store_as": "ctl"},
                {"id": "verdict", "action": "script", "code": code, "store_as": "res"},
                {"id": "later", "action": "script", "code": "1", "store_as": "late"},
            ],
        }))
        .unwrap();
        let mut ctx = Context::new("localhost".to_string(), Some(80), "http", None);
        let out = run_script(&def.steps[1], &def, &mut ctx);
        assert!(!ctx.vars.contains_key("res"));
        out
    }

    #[test]
    fn script_reading_a_missing_result_is_skipped() {
        let code = r#"if type_of(ctl) == "map" { ctl.status } else { 0 }"#;
        assert!(!run(code, &[]).unwrap());
    }

    #[test]
    fn script_reading_an_unknown_name_still_fails() {
        assert!(run("typo == 1", &[]).is_err());
        // Stored by a later step only: a mistake in the feed, not a missing reply.
        assert!(run("late == 1", &[]).is_err());
    }

    #[test]
    fn detector_keeps_the_error() {
        assert!(run("ctl.status", &["wordpress"]).is_err());
    }
}
