use indexmap::IndexMap;

use crate::checks::http::HttpVersion;
use crate::engine::context::Context;
use crate::engine::finding::{handle_outcome, to_json};
use crate::engine::shared_get::Key;
use crate::error::Result;
use crate::expr;
use crate::model::step::Step;
use crate::model::test_def::TestDef;

pub(super) fn resolve_port(port: &Option<String>, ctx: &Context) -> Option<u16> {
    let s = port.as_deref()?;
    let resolved = expr::interpolate_lenient(s, &ctx.vars);
    resolved.trim().parse().ok().or(ctx.target_port)
}

/// Interpolate a step's `method:` (default `GET`). An undefined variable is an error, never
/// a request sent with the literal `{{...}}` text as its method.
pub(super) fn resolve_method(method: Option<&str>, ctx: &Context) -> Result<String> {
    let raw = method.unwrap_or("GET");
    Ok(expr::interpolate(raw, &ctx.vars)?.trim().to_string())
}

pub async fn run(step: &Step, def: &TestDef, ctx: &mut Context) -> Result<bool> {
    // `method` is templated like `path` / `headers` / `body`, so shared includes such as
    // tests/common/http_base.yaml can take it from a var (`method: "{{http_method}}"`).
    let method = resolve_method(step.method.as_deref(), ctx)?;
    let method = method.as_str();
    let path = step.path.as_deref().unwrap_or("/");

    // Scheme comes from {{scheme}} injected by the runner (derived from the discovered service
    // name: "http" or "https"). tls_insecure only controls certificate validation.
    let scheme = ctx
        .vars
        .get("scheme")
        .and_then(|v| v.as_str())
        .unwrap_or("http");
    let port = resolve_port(&step.port, ctx).unwrap_or(if scheme == "https" { 443 } else { 80 });

    let url = expr::interpolate(
        &format!("{scheme}://{}:{}{}", ctx.target_host, port, path),
        &ctx.vars,
    )?;

    let mut headers = IndexMap::new();
    if let Some(h) = &step.headers {
        for (k, v) in h {
            headers.insert(
                expr::interpolate(k, &ctx.vars)?,
                expr::interpolate(v, &ctx.vars)?,
            );
        }
    }

    let body = match &step.body {
        Some(b) => Some(expr::interpolate(b, &ctx.vars)?),
        None => None,
    };

    let version = HttpVersion::parse(step.http_version.as_deref())?;
    let checker = ctx.http_clients.check(
        step.follow_redirects.unwrap_or(true),
        step.tls_insecure,
        step.timeout_secs,
        version,
    )?;

    // Never log a credential that a feed templated into the URL.
    let logged_url = ctx.redact(&url);

    // A plain read from a test that has only read so far may be another test's
    // reply (see `engine::shared_get`).
    let plain = matches!(method, "GET" | "HEAD")
        && headers.is_empty()
        && body.is_none()
        && !url.contains('?');
    ctx.acted |= !plain;
    let first_read = ctx.requested.insert(format!("{method} {url}"));
    let send = || checker.run(method, &url, &headers, body.as_deref());
    let reply = match &ctx.shared_gets {
        Some(shared) if !ctx.acted && first_read => {
            let key = Key {
                method: method.to_string(),
                url: url.clone(),
                follow_redirects: step.follow_redirects.unwrap_or(true),
                tls_insecure: step.tls_insecure,
                timeout_secs: step.timeout_secs,
                version,
            };
            shared.get_or_fetch(key, send).await
        }
        _ => send().await,
    };

    match reply {
        Ok(resp) => {
            tracing::debug!(
                step = %step.id,
                method,
                url = %logged_url,
                status = resp.status,
                duration_ms = resp.duration_ms,
                "http"
            );
            if let Some(key) = &step.store_as {
                ctx.set(key.clone(), to_json(&resp, step, def)?);
            }
            handle_outcome(&step.on_success, step, def, ctx, None)
        }
        Err(e) => {
            // reqwest embeds the request URL (percent-encoded, so possibly not
            // matching any redaction form) in its error text: drop it and log
            // the already-redacted `logged_url` instead.
            let err = match e {
                crate::error::NoctisError::Http(re) => re.without_url().to_string(),
                other => other.to_string(),
            };
            tracing::warn!(step = %step.id, url = %logged_url, "http error: {}", ctx.redact(&err));
            handle_outcome(&step.on_failure, step, def, ctx, None)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ctx() -> Context {
        Context::new("127.0.0.1", Some(8080), "http", None)
    }

    #[test]
    fn method_defaults_to_get() {
        assert_eq!(resolve_method(None, &ctx()).unwrap(), "GET");
    }

    #[test]
    fn method_literal_is_kept() {
        assert_eq!(resolve_method(Some("POST"), &ctx()).unwrap(), "POST");
    }

    #[test]
    fn method_template_is_interpolated() {
        // tests/common/http_base.yaml declares `method: "{{http_method}}"`.
        let mut c = ctx();
        c.set("http_method", serde_json::Value::String("GET".into()));
        assert_eq!(resolve_method(Some("{{http_method}}"), &c).unwrap(), "GET");
    }

    #[test]
    fn method_with_undefined_var_is_an_error() {
        assert!(resolve_method(Some("{{nope}}"), &ctx()).is_err());
    }
}
