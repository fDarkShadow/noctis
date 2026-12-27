use std::cell::Cell;
use std::collections::HashMap;
use std::sync::LazyLock;
use std::time::{Duration, Instant};

use rhai::{Dynamic, Engine, EvalAltResult, Scope};

use crate::error::{NoctisError, Result};

/// Rhai operation budget of a `condition:`.
const CONDITION_MAX_OPERATIONS: u64 = 100_000;

/// Rhai operation budget of a `script` step. It walks target-sized data: a version feed
/// reads every changelog heading of a plugin readme (about 220 operations each, a few
/// thousand headings on old plugins).
const SCRIPT_MAX_OPERATIONS: u64 = 1_000_000;

/// Longest a `script` step may run. Operations don't bound time (an array grown in a
/// loop costs more at each push) and scripts run on async workers over target data.
const SCRIPT_MAX_DURATION: Duration = Duration::from_secs(10);

/// Rhai operation budget of a `loop: over_expr:`. A list builder walks every item of a
/// (target-sized) stored result: it needs room to reach the runner's 10,000-item cap.
const OVER_EXPR_MAX_OPERATIONS: u64 = 5_000_000;

thread_local! {
    /// When the `script` step running on this thread must stop.
    static SCRIPT_DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
}

/// Building an engine registers every builtin and costs far more than most
/// conditions and scripts do, so one is built per budget and shared by all scans.
/// Evaluation takes `&Engine` and keeps variables in a per-call [`Scope`], so
/// nothing a feed defines carries over to the next one.
/// [`build_engine`] turns off the string interner for the same reason.
static CONDITION_ENGINE: LazyLock<Engine> =
    LazyLock::new(|| build_engine(CONDITION_MAX_OPERATIONS));
static SCRIPT_ENGINE: LazyLock<Engine> = LazyLock::new(|| {
    let mut engine = build_engine(SCRIPT_MAX_OPERATIONS);
    engine.on_progress(|_| {
        SCRIPT_DEADLINE
            .get()
            .filter(|deadline| Instant::now() >= *deadline)
            .map(|_| "script exceeded its time limit".into())
    });
    engine
});
/// Engine of `loop: over_expr:`.
static OVER_EXPR_ENGINE: LazyLock<Engine> =
    LazyLock::new(|| build_engine(OVER_EXPR_MAX_OPERATIONS));

pub fn eval_condition(expr: &str, vars: &HashMap<String, serde_json::Value>) -> Result<bool> {
    let mut scope = Scope::new();

    for (key, val) in vars {
        scope.push_dynamic(key.replace('.', "_"), json_to_dynamic(val));
    }

    let result: Dynamic = CONDITION_ENGINE
        .eval_expression_with_scope::<Dynamic>(&mut scope, expr)
        .map_err(|e| NoctisError::ExprError {
            step: "<condition>".to_string(),
            message: e.to_string(),
        })?;

    Ok(result.as_bool().unwrap_or(false))
}

pub fn eval_script(
    code: &str,
    vars: &mut HashMap<String, serde_json::Value>,
    step_id: &str,
) -> Result<serde_json::Value> {
    eval_script_within(code, vars, step_id, SCRIPT_MAX_DURATION)
}

fn eval_script_within(
    code: &str,
    vars: &mut HashMap<String, serde_json::Value>,
    step_id: &str,
    max_duration: Duration,
) -> Result<serde_json::Value> {
    let mut scope = Scope::new();

    for (key, val) in vars.iter() {
        scope.push_dynamic(key.replace('.', "_"), json_to_dynamic(val));
    }

    SCRIPT_DEADLINE.set(Some(Instant::now() + max_duration));
    let result = SCRIPT_ENGINE.eval_with_scope::<Dynamic>(&mut scope, code);
    SCRIPT_DEADLINE.set(None);
    let result: Dynamic = result.map_err(|e| NoctisError::ExprError {
        step: step_id.to_string(),
        message: match *e {
            EvalAltResult::ErrorTerminated(reason, _) => reason.to_string(),
            e => e.to_string(),
        },
    })?;

    // Write back only the variables the script actually changed. An untouched
    // var keeps its original JSON value, so nested stored results (e.g. a
    // `store_as` object read later as `{{vnc.response_hex}}`) survive (#393).
    for (key, val) in vars.iter_mut() {
        let rhai_name = key.replace('.', "_");
        if let Some(dyn_val) = scope.get_value::<Dynamic>(&rhai_name) {
            let new_val = dynamic_to_json(dyn_val);
            if new_val != dynamic_to_json(json_to_dynamic(val)) {
                *val = new_val;
            }
        }
    }

    Ok(dynamic_to_json(result))
}

/// Evaluate Rhai `code` (statements allowed, the last expression is the value) against
/// `vars` without writing anything back, and return its value as JSON. Used by
/// `loop: over_expr:`.
pub fn eval_value(
    code: &str,
    vars: &HashMap<String, serde_json::Value>,
    step_id: &str,
) -> Result<serde_json::Value> {
    let mut scope = Scope::new();
    for (key, val) in vars {
        scope.push_dynamic(key.replace('.', "_"), json_to_dynamic(val));
    }
    let result: Dynamic = OVER_EXPR_ENGINE
        .eval_with_scope::<Dynamic>(&mut scope, code)
        .map_err(|e| NoctisError::ExprError {
            step: step_id.to_string(),
            message: e.to_string(),
        })?;
    Ok(dynamic_to_json(result))
}

fn build_engine(max_operations: u64) -> Engine {
    let mut engine = Engine::new();
    engine.set_max_operations(max_operations);
    // The string interner is the one cache an evaluation writes to. On a shared engine
    // it would keep target strings across scans, and on contention Rhai puts the
    // thread to sleep (10 ms a try), which here is a tokio worker.
    engine.set_max_strings_interned(0);
    // Rhai sums every string of an array / map against this limit: a stored crawl result
    // with page bodies (`http_crawl` `bodies: true`, up to 2 MiB) must fit.
    engine.set_max_string_size(8 * 1024 * 1024);
    super::builtins::register(&mut engine);
    super::crypto::register(&mut engine);
    super::binpack::register(&mut engine);
    engine.register_fn("parse_json", parse_json);
    engine
}

/// `parse_json(text)`, replacing Rhai's own: that one reads JSON with the script lexer,
/// which refuses the `\/`, `\b`, `\f` and surrogate-pair escapes PHP and others write,
/// and its syntax error aborted the whole test, `try` or not.
fn parse_json(text: &str) -> std::result::Result<Dynamic, Box<EvalAltResult>> {
    serde_json::from_str::<serde_json::Value>(text)
        .map(|v| json_to_dynamic(&v))
        .map_err(|e| format!("parse_json: {e}").into())
}

pub(crate) fn json_to_dynamic(v: &serde_json::Value) -> Dynamic {
    match v {
        serde_json::Value::Null => Dynamic::UNIT,
        serde_json::Value::Bool(b) => Dynamic::from(*b),
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Dynamic::from(i)
            } else if let Some(f) = n.as_f64() {
                Dynamic::from(f)
            } else {
                Dynamic::UNIT
            }
        }
        serde_json::Value::String(s) => Dynamic::from(s.clone()),
        serde_json::Value::Array(arr) => {
            let v: rhai::Array = arr.iter().map(json_to_dynamic).collect();
            Dynamic::from(v)
        }
        serde_json::Value::Object(map) => {
            let mut m = rhai::Map::new();
            for (k, v) in map {
                m.insert(k.clone().into(), json_to_dynamic(v));
            }
            Dynamic::from(m)
        }
    }
}

pub(crate) fn dynamic_to_json(d: Dynamic) -> serde_json::Value {
    if d.is_unit() {
        serde_json::Value::Null
    } else if let Some(b) = d.clone().try_cast::<bool>() {
        serde_json::Value::Bool(b)
    } else if let Some(i) = d.clone().try_cast::<i64>() {
        serde_json::Value::Number(i.into())
    } else if let Some(f) = d.clone().try_cast::<f64>() {
        serde_json::json!(f)
    } else if let Some(s) = d.clone().try_cast::<String>() {
        serde_json::Value::String(s)
    } else if let Some(arr) = d.clone().try_cast::<rhai::Array>() {
        serde_json::Value::Array(arr.into_iter().map(dynamic_to_json).collect())
    } else if let Some(map) = d.clone().try_cast::<rhai::Map>() {
        serde_json::Value::Object(
            map.into_iter()
                .map(|(k, v)| (k.to_string(), dynamic_to_json(v)))
                .collect(),
        )
    } else {
        serde_json::Value::String(d.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn v(pairs: &[(&str, serde_json::Value)]) -> HashMap<String, serde_json::Value> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.clone()))
            .collect()
    }

    #[test]
    fn parse_json_reads_what_web_applications_send() {
        // PHP writes "/" as "\/" and an emoji as a surrogate pair; \b and \f are legal JSON.
        // Rhai's own parse_json refused all of them and aborted the test (no finding).
        let mut vars = v(&[(
            "body",
            json!(
                r#"{"url":"http:\/\/a","emoji":"\ud83c\udf89","ctl":"\b\f","n":null,"a":1,"a":2}"#
            ),
        )]);
        let out = eval_script(
            r#"let d = parse_json(body); [d.url, d.emoji, d.ctl.len(), type_of(d.n), d.a]"#,
            &mut vars,
            "s",
        )
        .unwrap();
        assert_eq!(out, json!(["http://a", "\u{1F389}", 2, "()", 2]));
    }

    #[test]
    fn parse_json_error_can_be_caught_by_the_script() {
        let out = eval_script(
            r#"let out = "parsed"; try { parse_json("{\"a\":"); } catch { out = "caught"; } out"#,
            &mut HashMap::new(),
            "s",
        )
        .unwrap();
        assert_eq!(out, json!("caught"));
    }

    // ── eval_condition ────────────────────────────────────────────────────

    #[test]
    fn shared_engine_keeps_nothing_between_evaluations() {
        let mut vars = HashMap::new();
        eval_script("fn leaked() { 1 } let secret = 2;", &mut vars, "a").unwrap();
        assert!(eval_condition("leaked() == 1", &vars).is_err());
        assert!(eval_script("leaked()", &mut vars, "b").is_err());
        assert!(eval_script("secret", &mut vars, "c").is_err());
    }

    #[test]
    fn script_reads_every_heading_of_a_long_changelog() {
        // The version loop of the WordPress readme feeds, on more headings than any
        // real readme has: it used to fail with "Too many operations" (#18947).
        let readme: String = (0..3000)
            .map(|i| format!("= 1.{}.{} =\n* fix\n", i / 100, i % 100))
            .collect();
        let code = r#"
            fn parts(s) { let p = []; for t in split(s, ".") { p.push(int(t)); } p }
            let best = [0, 0, 0];
            let shown = "";
            for l in split(egrep("(?m)^=+\\s*[0-9.]+\\s*=+$", body), "\n") {
                let h = eregmatch("([0-9]+(\\.[0-9]+)+)", l);
                if h.len() >= 2 {
                    let v = parts(h[1]);
                    for i in 0..3 {
                        if v[i] != best[i] {
                            if v[i] > best[i] { best = v; shown = h[1]; }
                            break;
                        }
                    }
                }
            }
            shown
        "#;
        let mut vars = v(&[("body", json!(readme))]);
        assert_eq!(eval_script(code, &mut vars, "s").unwrap(), json!("1.29.99"));
    }

    #[test]
    fn script_budget_is_bounded() {
        let err = eval_script("loop { }", &mut HashMap::new(), "s").unwrap_err();
        assert!(err.to_string().contains("Too many operations"), "{err}");
    }

    #[test]
    fn script_past_its_time_limit_is_stopped() {
        let err =
            eval_script_within("loop { }", &mut HashMap::new(), "s", Duration::ZERO).unwrap_err();
        assert!(err.to_string().contains("time limit"), "{err}");
    }

    #[test]
    fn condition_literal_true() {
        assert!(eval_condition("true", &HashMap::new()).unwrap());
    }

    #[test]
    fn condition_literal_false() {
        assert!(!eval_condition("false", &HashMap::new()).unwrap());
    }

    #[test]
    fn condition_integer_var_eq() {
        let vars = v(&[("status", json!(200i64))]);
        assert!(eval_condition("status == 200", &vars).unwrap());
        assert!(!eval_condition("status == 404", &vars).unwrap());
    }

    #[test]
    fn condition_bool_var() {
        let vars = v(&[("oob_enabled", json!(true))]);
        assert!(eval_condition("oob_enabled", &vars).unwrap());
    }

    #[test]
    fn condition_bool_var_false() {
        let vars = v(&[("oob_enabled", json!(false))]);
        assert!(!eval_condition("oob_enabled", &vars).unwrap());
    }

    #[test]
    fn condition_non_bool_result_coerces_false() {
        // Expression returns integer — as_bool() returns None → false
        assert!(!eval_condition("42", &HashMap::new()).unwrap());
    }

    #[test]
    fn condition_dot_key_flattened_to_underscore() {
        let vars = v(&[("resp.status", json!(200i64))]);
        assert!(eval_condition("resp_status == 200", &vars).unwrap());
    }

    #[test]
    fn condition_stored_result_dot_notation() {
        // A `store_as` result is pushed as one map under its own name: fields are
        // reached with dot notation, never through a flattened `resp_status` (#1103).
        let vars = v(&[(
            "resp",
            json!({"status": 200i64, "headers": {"content-type": "text/html"}}),
        )]);
        assert!(eval_condition("resp.status == 200", &vars).unwrap());
        assert!(eval_condition(r#"resp.headers["content-type"] == "text/html""#, &vars).unwrap());
        // `resp_status` is undefined: eval errors, which the runner treats as false.
        assert!(eval_condition("resp_status == 200", &vars).is_err());
    }

    #[test]
    fn condition_syntax_error() {
        assert!(eval_condition("@!@#$", &HashMap::new()).is_err());
    }

    // ── eval_script ───────────────────────────────────────────────────────

    #[test]
    fn script_returns_last_expression() {
        let mut vars = HashMap::new();
        assert_eq!(eval_script("1 + 1", &mut vars, "s").unwrap(), json!(2i64));
    }

    #[test]
    fn script_mutates_existing_var() {
        let mut vars = v(&[("x", json!(10i64))]);
        eval_script("x = x * 2", &mut vars, "s").unwrap();
        assert_eq!(vars["x"], json!(20i64));
    }

    #[test]
    fn script_string_result() {
        let mut vars = HashMap::new();
        assert_eq!(
            eval_script(r#""hello""#, &mut vars, "s").unwrap(),
            json!("hello")
        );
    }

    #[test]
    fn script_syntax_error() {
        let mut vars = HashMap::new();
        assert!(eval_script("let @@@ = 1;", &mut vars, "s").is_err());
    }

    #[test]
    fn script_reads_nested_result_map_property() {
        // A stored step result is a nested object; the script reaches into it as
        // a Rhai map property (how feeds consume `tcp_send`/`http_request` output).
        let mut vars = v(&[("resp", json!({"response_hex": "0102030405"}))]);
        let out = eval_script("substr(resp.response_hex, 2, 5)", &mut vars, "s").unwrap();
        assert_eq!(out, json!("0203"));
    }

    #[test]
    fn script_cve_2022_24706_challenge_digest() {
        // Regression for the CVE-2022-24706 feed: parse the big-endian u32
        // challenge at byte offset 9 (hex offset 18) of the Erlang 'n' reply,
        // then build the challenge-reply frame from MD5("monster"+challenge).
        let reply_hex = "00166e000500000000010203046e6f63746973406d6f636b";
        let mut vars = v(&[("name_reply", json!({"response_hex": reply_hex}))]);
        let code = r#"
            let challenge = u32be(substr(name_reply.response_hex, 18, 25));
            let digest = md5("monster" + challenge.to_string());
            "00157200000000" + digest
        "#;
        let out = eval_script(code, &mut vars, "s").unwrap();
        // challenge 0x01020304 = 16909060; MD5("monster16909060") is fixed.
        assert_eq!(out, json!("00157200000000b4ae6978053f3042dd26b037a0851ba4"));
    }

    /// Run the shipped `general/smb-signing-not-required` feed's parse script
    /// against a canned SMB2 NEGOTIATE reply (hex) — the feed's own code, so a
    /// broken offset in the YAML fails here, not only end-to-end.
    fn smb2_parse(reply_hex: serde_json::Value) -> serde_json::Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/vulnerabilities/general/smb-signing-not-required.yaml");
        let def = crate::loader::load(&path).unwrap();
        let step = def
            .steps
            .iter()
            .find(|s| s.id == "parse-negotiate")
            .expect("parse-negotiate step");
        let mut vars = v(&[("smb", json!({"connected": true, "response_hex": reply_hex}))]);
        eval_script(step.code.as_deref().unwrap(), &mut vars, "s").unwrap()
    }

    // SMB2 NEGOTIATE response prefix: NBSS + 64-byte SMB2 header (status 0,
    // command NEGOTIATE) + StructureSize 65; then SecurityMode + DialectRevision.
    const SMB2_HDR: &str = "000000aefe534d42400000000000000000000100010000000000000000000000\
                            0000000000000000000000000000000000000000000000000000000000000000\
                            000000004100";

    #[test]
    fn script_smb2_negotiate_signing_not_required() {
        let out = smb2_parse(json!(format!("{SMB2_HDR}0100110301006e6f6374")));
        assert_eq!(out["smb2"], json!(true));
        assert_eq!(out["dialect"], json!("3.1.1"));
        assert_eq!(out["dialect_hex"], json!("0311"));
        assert_eq!(out["security_mode"], json!(1));
        assert_eq!(out["signing_required"], json!(false));
        assert_eq!(out["legacy_only"], json!(false));
    }

    #[test]
    fn script_smb2_negotiate_signing_required() {
        let out = smb2_parse(json!(format!("{SMB2_HDR}0300020300006e6f6374")));
        assert_eq!(out["smb2"], json!(true));
        assert_eq!(out["dialect"], json!("3.0.2"));
        assert_eq!(out["signing_required"], json!(true));
    }

    #[test]
    fn script_smb2_negotiate_legacy_only_dialect() {
        let out = smb2_parse(json!(format!("{SMB2_HDR}0100100200006e6f6374")));
        assert_eq!(out["dialect"], json!("2.1"));
        assert_eq!(out["legacy_only"], json!(true));
        assert_eq!(out["signing_required"], json!(false));
    }

    #[test]
    fn script_smb2_negotiate_rejects_non_smb2_replies() {
        // SMB1 reply, short reply, error status, and no reply at all.
        let smb1 = "00000023ff534d4272000000009853c800000000000000000000000000002f4b00000000010000";
        let err_status = SMB2_HDR.replacen("4000000000000000", "4000000022000000", 1);
        // Our own NEGOTIATE request echoed back (an echo service on an "smb" port):
        // SMB2 signature, status 0, command 0 — but no SERVER_TO_REDIR flag and a
        // request StructureSize of 36, so it must not count as a response.
        let echo = "0000009efe534d42400000000000000000000100000000000000000000000000\
                    0000000000000000000000000000000000000000000000000000000000000000\
                    000000002400050001000000000000006e6f637469732d736d622d70726f6265\
                    700000000100000002021002000302031103000001002600000000000100200001\
                    006e6f637469732d707265617574682d696e746567726974792d73616c742d3332";
        // A response-shaped reply with an unknown dialect.
        let unknown_dialect = format!("{SMB2_HDR}0100ffff01006e6f6374");
        for reply in [
            json!(smb1),
            json!("0000"),
            json!(format!("{err_status}0100110301006e6f6374")),
            json!(null),
            json!(echo),
            json!(unknown_dialect),
        ] {
            assert_eq!(smb2_parse(reply.clone())["smb2"], json!(false), "{reply}");
        }
    }

    /// Run the shipped `general/smbv1-enabled` feed's parse script against a
    /// canned SMB1 NEGOTIATE reply (hex) — the feed's own code.
    fn smb1_parse(reply_hex: serde_json::Value) -> serde_json::Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/vulnerabilities/general/smbv1-enabled.yaml");
        let def = crate::loader::load(&path).unwrap();
        let step = def
            .steps
            .iter()
            .find(|s| s.id == "parse-negotiate")
            .expect("parse-negotiate step");
        let mut vars = v(&[("smb", json!({"connected": true, "response_hex": reply_hex}))]);
        eval_script(step.code.as_deref().unwrap(), &mut vars, "s").unwrap()
    }

    // SMB1 NEGOTIATE response from infra/docker/smb-mock (vuln): NBSS + 32-byte
    // SMB1 header (command 0x72, status 0, Flags 0x98) + WordCount 1 + DialectIndex 0.
    const SMB1_ACCEPT: &str =
        "00000023ff534d4272000000009853c800000000000000000000000000002f4b00000000010000";

    #[test]
    fn script_smb1_negotiate_accepted() {
        let out = smb1_parse(json!(SMB1_ACCEPT));
        assert_eq!(out["smb1"], json!(true));
        assert_eq!(out["flags"], json!(0x98));
        assert_eq!(out["dialect_index"], json!(0));
        // A Windows-style reply (WordCount 17, more words after DialectIndex).
        let nt = format!("{}1100000300", &SMB1_ACCEPT[..72]);
        assert_eq!(smb1_parse(json!(nt))["smb1"], json!(true));
        // Real Samba 4.19 (`server min protocol = NT1`), reply cut after the words.
        let samba = "0000009fff534d4272000000008853c800000000000000000000000000002f4b\
                     00000000110000033200010004410000000001004b1e0000fdf38080846613ba";
        assert_eq!(smb1_parse(json!(samba))["smb1"], json!(true));
    }

    #[test]
    fn script_smb1_negotiate_rejects_non_accepting_replies() {
        // Our own SMB1 NEGOTIATE request echoed back (#2380): Flags 0x18, no reply bit.
        let echo = "0000002fff534d4272000000001853c800000000000000000000000000002f4b\
                    00000000000c00024e54204c4d20302e313200";
        // SMB1 reply, no dialect accepted (DialectIndex 0xFFFF): SMBv1 refused.
        let no_dialect = format!("{}01ffff", &SMB1_ACCEPT[..72]);
        // Real Samba 4.19 with `server min protocol = SMB2_02`: the same refusal.
        let samba_smb2_only =
            "00000025ff534d4272000000008813c000000000000000000000000000002f4b0000000001ffff0000";
        // SMB1 reply with an error status.
        let err_status = SMB1_ACCEPT.replacen("ff534d427200000000", "ff534d4272220000c0", 1);
        // Another command than NEGOTIATE.
        let other_cmd = SMB1_ACCEPT.replacen("ff534d4272", "ff534d4273", 1);
        // SMB2 reply (SMBv1 disabled, server answered SMB2).
        let smb2 = SMB1_ACCEPT.replacen("ff534d42", "fe534d42", 1);
        for reply in [
            json!(echo),
            json!(no_dialect),
            json!(samba_smb2_only),
            json!(err_status),
            json!(other_cmd),
            json!(smb2),
            json!("0000"),
            json!(null),
        ] {
            assert_eq!(smb1_parse(reply.clone())["smb1"], json!(false), "{reply}");
        }
    }

    /// Run the shipped `cisco-smart-install/CVE-2018-0171` feed's parse script
    /// against a canned SMI identify reply (hex) — the feed's own code.
    fn smi_parse(reply_hex: serde_json::Value) -> serde_json::Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/vulnerabilities/cisco-smart-install/CVE-2018-0171.yaml");
        let def = crate::loader::load(&path).unwrap();
        let step = def
            .steps
            .iter()
            .find(|s| s.id == "parse-smi")
            .expect("parse-smi step");
        let mut vars = v(&[("smi", json!({"connected": true, "response_hex": reply_hex}))]);
        eval_script(step.code.as_deref().unwrap(), &mut vars, "s").unwrap()
    }

    #[test]
    fn script_smi_identify_response_enabled() {
        // The genuine SMI identify response (first word 0x00000004).
        let out = smi_parse(json!("000000040000000000000003000000080000000100000000"));
        assert_eq!(out["smi_enabled"], json!(true));
        assert_eq!(out["word0"], json!(4));
        assert_eq!(out["word2"], json!(3));
    }

    #[test]
    fn script_smi_identify_rejects_non_smi_replies() {
        for reply in [
            // Our own probe echoed back (first word 0x00000001, not 0x00000004).
            json!("000000010000000100000004000000080000000100000000"),
            // Constant / garbage reply of the right length.
            json!("aaaaaaaabbbbbbbbccccccccddddddddeeeeeeeeffffffff"),
            // Right first word but wrong trailing structure.
            json!("000000040000000000000003000000080000000900000000"),
            // Too short.
            json!("00000004"),
            // No reply at all.
            json!(null),
        ] {
            assert_eq!(
                smi_parse(reply.clone())["smi_enabled"],
                json!(false),
                "{reply}"
            );
        }
    }

    /// Run the shipped `general/CVE-2020-0796` (SMBGhost) feed's parse script
    /// against a canned SMB2 NEGOTIATE reply (hex) — the feed's own code, so a
    /// broken negotiate-context offset in the YAML fails here, not only e2e.
    fn smbghost_parse(reply_hex: serde_json::Value) -> serde_json::Value {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/vulnerabilities/general/CVE-2020-0796.yaml");
        let def = crate::loader::load(&path).unwrap();
        let step = def
            .steps
            .iter()
            .find(|s| s.id == "parse-negotiate")
            .expect("parse-negotiate step");
        let mut vars = v(&[("smb", json!({"connected": true, "response_hex": reply_hex}))]);
        eval_script(step.code.as_deref().unwrap(), &mut vars, "s").unwrap()
    }

    // Canned NEGOTIATE responses from the mock (infra/docker/smbghost-mock),
    // generated by its own byte layout. vuln: 3.1.1 + preauth-integrity +
    // compression context; patched: 3.1.1 + preauth-integrity only; legacy: 3.0.2.
    const SMBGHOST_VULN: &str = "000000c2fe534d4240000000000000000000010001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000041000100110302006e6f637469732d736d6267686f7374210000000000000100000001000000010000000000000000000000000000000000800000008000000001002600000000000100200001000000000000000000000000000000000000000000000000000000000000000000000003000a000000000001000000000000000300";
    const SMBGHOST_PATCHED: &str = "000000b0fe534d4240000000000000000000010001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000041000100110301006e6f637469732d736d6267686f73742100000000000001000000010000000100000000000000000000000000000000008000000080000000010026000000000001002000010000000000000000000000000000000000000000000000000000000000000000000000";
    const SMBGHOST_LEGACY: &str = "00000080fe534d4240000000000000000000010001000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000041000100020300006e6f637469732d736d6267686f73742100000000000001000000010000000100000000000000000000000000000000008000000000000000";

    #[test]
    fn script_smbghost_compression_enabled_is_vulnerable() {
        let out = smbghost_parse(json!(SMBGHOST_VULN));
        assert_eq!(out["smb2"], json!(true));
        assert_eq!(out["dialect"], json!("3.1.1"));
        assert_eq!(out["dialect_hex"], json!("0311"));
        assert_eq!(out["compression_supported"], json!(true));
        assert_eq!(out["compression_algo_count"], json!(1));
        assert_eq!(out["vulnerable"], json!(true));
    }

    #[test]
    fn script_smbghost_compression_disabled_is_clean() {
        // 3.1.1 negotiated but no compression context — patched / DisableCompression.
        let out = smbghost_parse(json!(SMBGHOST_PATCHED));
        assert_eq!(out["smb2"], json!(true));
        assert_eq!(out["dialect"], json!("3.1.1"));
        assert_eq!(out["compression_supported"], json!(false));
        assert_eq!(out["vulnerable"], json!(false));
    }

    #[test]
    fn script_smbghost_non_311_dialect_is_clean() {
        // SMB 3.0.2 server cannot be SMBGhost regardless of anything else.
        let out = smbghost_parse(json!(SMBGHOST_LEGACY));
        assert_eq!(out["smb2"], json!(true));
        assert_eq!(out["dialect"], json!("3.0.2"));
        assert_eq!(out["compression_supported"], json!(false));
        assert_eq!(out["vulnerable"], json!(false));
    }

    #[test]
    fn script_smbghost_rejects_non_smb2_replies() {
        let smb1 = "00000023ff534d4272000000009853c800000000000000000000000000002f4b00000000010000";
        for reply in [json!(smb1), json!("0000"), json!(null)] {
            let out = smbghost_parse(reply.clone());
            assert_eq!(out["smb2"], json!(false), "{reply}");
            assert_eq!(out["vulnerable"], json!(false), "{reply}");
        }
    }

    // ── json_to_dynamic / dynamic_to_json ─────────────────────────────────

    #[test]
    fn null_roundtrip() {
        let d = json_to_dynamic(&serde_json::Value::Null);
        assert_eq!(dynamic_to_json(d), serde_json::Value::Null);
    }

    #[test]
    fn bool_roundtrip() {
        let d = json_to_dynamic(&json!(true));
        assert_eq!(dynamic_to_json(d), json!(true));
    }

    #[test]
    fn integer_roundtrip() {
        let d = json_to_dynamic(&json!(42i64));
        assert_eq!(dynamic_to_json(d), json!(42i64));
    }

    #[test]
    fn string_roundtrip() {
        let d = json_to_dynamic(&json!("hello"));
        assert_eq!(dynamic_to_json(d), json!("hello"));
    }

    #[test]
    fn float_dynamic_to_json_is_number() {
        let d = Dynamic::from(2.5f64);
        assert!(dynamic_to_json(d).is_number());
    }

    #[test]
    fn array_roundtrip() {
        let v = json!([1i64, "a", [true, null]]);
        assert_eq!(dynamic_to_json(json_to_dynamic(&v)), v);
    }

    #[test]
    fn object_roundtrip() {
        let v = json!({"connected": true, "responses": ["x"], "nested": {"n": 1i64}});
        assert_eq!(dynamic_to_json(json_to_dynamic(&v)), v);
    }

    // ── #393: script must not clobber stored-result objects ──────────────

    #[test]
    fn script_preserves_untouched_stored_object() {
        let stored = json!({
            "connected": true,
            "response_hex": "524642",
            "responses": ["RFB 003.008"],
            "banner": null,
            "port": 18446744073709551615u64
        });
        let mut vars = v(&[("vnc", stored.clone()), ("x", json!(1i64))]);
        eval_script("let y = 42; y", &mut vars, "s").unwrap();
        assert_eq!(vars["vnc"], stored);
        assert_eq!(
            crate::expr::interpolate("{{vnc.response_hex}}", &vars).unwrap(),
            "524642"
        );
        assert!(eval_condition("vnc.connected == true", &vars).unwrap());
    }

    #[test]
    fn script_mutated_object_written_back_as_object() {
        let mut vars = v(&[("r", json!({"a": 1i64}))]);
        eval_script("r.b = 2; r", &mut vars, "s").unwrap();
        assert_eq!(vars["r"], json!({"a": 1i64, "b": 2i64}));
    }
}
