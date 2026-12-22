//! `http_crawl` — store the scan's crawl of the matched HTTP(S) origin (#7253).

use url::Url;

use crate::crawl::{CrawlCache, CrawlConfig};
use crate::engine::context::Context;
use crate::engine::finding::handle_outcome;
use crate::error::{NoctisError, Result};
use crate::model::step::Step;
use crate::model::test_def::TestDef;

use super::http::resolve_port;

/// `scheme://host:port/` of the step's target.
fn base_url(step: &Step, def: &TestDef, ctx: &Context) -> Result<Url> {
    let scheme = ctx
        .vars
        .get("scheme")
        .and_then(|v| v.as_str())
        .unwrap_or("http");
    let port = resolve_port(&step.port, ctx)
        .or(ctx.target_port)
        .unwrap_or(if scheme == "https" { 443 } else { 80 });
    let host = if ctx.target_host.contains(':') && !ctx.target_host.starts_with('[') {
        format!("[{}]", ctx.target_host)
    } else {
        ctx.target_host.clone()
    };
    Url::parse(&format!("{scheme}://{host}:{port}/")).map_err(|e| NoctisError::StepError {
        test: def.uid.to_string(),
        step: step.id.clone(),
        message: format!("invalid crawl target {host}:{port}: {e}"),
    })
}

/// Crawl the target origin (`port:` defaults to the matched service's port) once per
/// scan — every feed that asks gets the same result — store it under `store_as` (page
/// bodies only with `bodies: true`), then run `on_success` when at least one page answered,
/// `on_failure` otherwise (crawl disabled, nothing reachable).
pub async fn run(step: &Step, def: &TestDef, ctx: &mut Context) -> Result<bool> {
    let base = base_url(step, def, ctx)?;
    let result = match ctx.crawl.clone() {
        Some(cache) => cache.get(&base).await,
        None => CrawlCache::new(CrawlConfig::default()).get(&base).await,
    };
    let answered = result["pages"]
        .as_array()
        .is_some_and(|pages| !pages.is_empty());
    if let Some(key) = &step.store_as {
        let mut value = (*result).clone();
        if !step.bodies {
            if let Some(pages) = value["pages"].as_array_mut() {
                for p in pages {
                    p["body"] = serde_json::Value::Null;
                }
            }
        }
        ctx.set(key.clone(), value);
    }
    if answered {
        handle_outcome(&step.on_success, step, def, ctx, None)
    } else {
        handle_outcome(&step.on_failure, step, def, ctx, None)
    }
}
