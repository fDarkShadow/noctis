use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{header, StatusCode};
use axum::response::Response;
use axum::Router;

use super::*;

#[derive(Clone)]
struct Site {
    pages: Arc<HashMap<String, (u16, &'static str, String)>>,
    hits: Arc<std::sync::Mutex<Vec<String>>>,
    count: Arc<AtomicUsize>,
}

async fn serve_page(State(site): State<Site>, req: Request) -> Response {
    let pq = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_default();
    site.count.fetch_add(1, Ordering::SeqCst);
    site.hits
        .lock()
        .unwrap()
        .push(format!("{} {pq}", req.method()));
    let (status, ct, body) = site
        .pages
        .get(&pq)
        .or_else(|| site.pages.get(req.uri().path()))
        .cloned()
        .unwrap_or((404, "text/html", "<h1>404</h1>".into()));
    let mut b = Response::builder()
        .status(StatusCode::from_u16(status).unwrap())
        .header(header::CONTENT_TYPE, ct);
    if (300..400).contains(&status) {
        b = b.header(header::LOCATION, body.clone());
    }
    // `{HOST}` in a canned body becomes this server's own host:port.
    let host = req
        .headers()
        .get(header::HOST)
        .and_then(|h| h.to_str().ok())
        .unwrap_or_default()
        .to_string();
    let query = req.uri().query().unwrap_or_default().to_string();
    b.body(Body::from(
        body.replace("{HOST}", &host).replace("{QUERY}", &query),
    ))
    .unwrap()
}

/// A local site; returns its base URL and the request log.
async fn site(pages: &[(&str, u16, &'static str, &str)]) -> (Url, Site) {
    let s = Site {
        pages: Arc::new(
            pages
                .iter()
                .map(|(p, st, ct, b)| (p.to_string(), (*st, *ct, b.to_string())))
                .collect(),
        ),
        hits: Arc::default(),
        count: Arc::default(),
    };
    let app = Router::new().fallback(serve_page).with_state(s.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (Url::parse(&format!("http://{addr}/")).unwrap(), s)
}

const HTML: &str = "text/html; charset=utf-8";

fn demo_site() -> Vec<(&'static str, u16, &'static str, &'static str)> {
    vec![
        (
            "/robots.txt",
            200,
            "text/plain",
            "User-agent: *\nDisallow: /secret/\n",
        ),
        (
            "/",
            200,
            HTML,
            r#"<a href="/about.html">about</a> <a href="search.php?q=x&page=1">s</a>
               <a href="/logout.php">bye</a> <a href="http://other.example/x">ext</a>
               <script src="/js/app.js"></script> <a href="/files/report.pdf">pdf</a>
               <a href="/old">moved</a>
               <form action="/login.php" method="POST"><input name="user"><input name="pass" type="password"></form>"#,
        ),
        (
            "/about.html",
            200,
            HTML,
            r#"<a href="/admin/panel.php?id=3">admin</a>"#,
        ),
        ("/search.php", 200, HTML, "results"),
        ("/old", 301, HTML, "/new/"),
        ("/new/", 200, HTML, "new home"),
        ("/admin/", 403, HTML, "Forbidden"),
        ("/admin/panel.php", 200, HTML, "panel"),
        ("/login.php", 200, HTML, "login"),
        ("/secret/", 401, HTML, "auth"),
    ]
}

fn paths(v: &Value, list: &str) -> Vec<String> {
    v[list]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["path"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn crawls_links_forms_dirs_and_respects_scope() {
    let (base, s) = site(&demo_site()).await;
    let r = serde_json::to_value(crawl(&base, &CrawlConfig::default()).await).unwrap();

    let mut pages = paths(&r, "pages");
    pages.sort();
    assert_eq!(
        pages,
        vec![
            "/",
            "/about.html",
            "/admin/",
            "/admin/panel.php?id=3",
            "/login.php",
            "/new/",
            "/old",
            "/search.php?q=x&page=1",
            "/secret/",
        ]
    );
    assert!(r["complete"].as_bool().unwrap());
    // Excluded, static and off-origin targets are never requested.
    let hits = s.hits.lock().unwrap().clone();
    assert!(hits.iter().all(|h| h.starts_with("GET ")), "{hits:?}");
    assert!(!hits
        .iter()
        .any(|h| h.contains("logout") || h.contains("app.js") || h.contains(".pdf")));

    let eps = r["endpoints"].as_array().unwrap();
    let search = eps.iter().find(|e| e["path"] == "/search.php").unwrap();
    assert_eq!(search["method"], "GET");
    assert_eq!(search["source"], "link");
    assert_eq!(
        search["params"],
        serde_json::json!({ "q": "x", "page": "1" })
    );
    let login = eps.iter().find(|e| e["path"] == "/login.php").unwrap();
    assert_eq!(login["method"], "POST");
    assert_eq!(login["source"], "form");
    assert_eq!(
        login["params"],
        serde_json::json!({ "user": "", "pass": "" })
    );

    let dirs: Vec<(String, Option<u64>)> = r["dirs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| (d["path"].as_str().unwrap().into(), d["status"].as_u64()))
        .collect();
    assert!(dirs.contains(&("/admin/".into(), Some(403))));
    assert!(dirs.contains(&("/secret/".into(), Some(401))));
    assert!(dirs.contains(&("/js/".into(), None)));

    assert_eq!(
        r["assets"],
        serde_json::json!(["/js/app.js", "/files/report.pdf"])
    );
    assert_eq!(r["external"], serde_json::json!(["http://other.example/x"]));
    let home = r["pages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["path"] == "/")
        .unwrap();
    assert!(home["body"].as_str().unwrap().contains("about.html"));
    let old = r["pages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["path"] == "/old")
        .unwrap();
    assert_eq!(old["location"], "/new/");
}

#[tokio::test]
async fn respect_robots_skips_disallowed() {
    let (base, _) = site(&demo_site()).await;
    let cfg = CrawlConfig {
        respect_robots: true,
        ..CrawlConfig::default()
    };
    let r = serde_json::to_value(crawl(&base, &cfg).await).unwrap();
    assert!(!paths(&r, "pages").contains(&"/secret/".to_string()));
}

#[tokio::test]
async fn page_and_depth_limits() {
    let (base, s) = site(&demo_site()).await;
    let cfg = CrawlConfig {
        max_pages: 3,
        ..CrawlConfig::default()
    };
    let r = serde_json::to_value(crawl(&base, &cfg).await).unwrap();
    assert!(r["pages"].as_array().unwrap().len() <= 3);
    assert!(!r["complete"].as_bool().unwrap());
    // robots.txt + sitemap.xml + at most 3 pages.
    assert!(s.count.load(Ordering::SeqCst) <= 5);

    let (base, _) = site(&demo_site()).await;
    let cfg = CrawlConfig {
        max_depth: 0,
        ..CrawlConfig::default()
    };
    let r = serde_json::to_value(crawl(&base, &cfg).await).unwrap();
    // Depth 0 = the start page, plus the depth-1 robots seed is out of reach.
    assert_eq!(paths(&r, "pages"), vec!["/"]);
}

#[tokio::test]
async fn disabled_sends_nothing() {
    let (base, s) = site(&demo_site()).await;
    let cfg = CrawlConfig {
        enabled: false,
        ..CrawlConfig::default()
    };
    let r = crawl(&base, &cfg).await;
    assert!(!r.enabled && r.pages.is_empty());
    assert_eq!(s.count.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn cache_crawls_once_per_origin() {
    let (base, s) = site(&demo_site()).await;
    let cache = Arc::new(CrawlCache::new(CrawlConfig::default()));
    let mut set = JoinSet::new();
    for _ in 0..8 {
        let cache = cache.clone();
        let base = base.clone();
        set.spawn(async move { cache.get(&base).await });
    }
    let mut results = Vec::new();
    while let Some(r) = set.join_next().await {
        results.push(r.unwrap());
    }
    let once = s.count.load(Ordering::SeqCst);
    assert!(results.iter().all(|r| Arc::ptr_eq(r, &results[0])));
    // A later call reuses the result too.
    let _ = cache.get(&base).await;
    assert_eq!(s.count.load(Ordering::SeqCst), once);
}

#[tokio::test]
async fn sitemap_seeds_and_body_cap() {
    let big = "<p>".to_string() + "x".repeat(100_000).as_str();
    let big: &'static str = Box::leak(big.into_boxed_str());
    let (base, _) = site(&[
        ("/", 200, HTML, "home"),
        (
            "/sitemap.xml",
            200,
            "application/xml",
            "<urlset><url><loc>/hidden.html</loc></url></urlset>",
        ),
        ("/hidden.html", 200, HTML, big),
    ])
    .await;
    // A relative <loc> is not a URL: only absolute same-origin entries are kept.
    let r = serde_json::to_value(crawl(&base, &CrawlConfig::default()).await).unwrap();
    assert_eq!(paths(&r, "pages"), vec!["/"]);

    let (base2, _) = site(&[
        ("/", 200, HTML, "home"),
        (
            "/sitemap.xml",
            200,
            "application/xml",
            "<urlset><url><loc>http://{HOST}/hidden.html</loc></url></urlset>",
        ),
        ("/hidden.html", 200, HTML, "hidden"),
    ])
    .await;
    let r = serde_json::to_value(crawl(&base2, &CrawlConfig::default()).await).unwrap();
    assert_eq!(paths(&r, "pages"), vec!["/", "/hidden.html"]);

    let (base3, _) = site(&[
        ("/", 200, HTML, r#"<a href="/hidden.html">h</a>"#),
        ("/hidden.html", 200, HTML, big),
    ])
    .await;
    let r = serde_json::to_value(crawl(&base3, &CrawlConfig::default()).await).unwrap();
    let hidden = r["pages"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["path"] == "/hidden.html")
        .unwrap();
    assert_eq!(hidden["body"].as_str().unwrap().len(), MAX_BODY_BYTES);
}

#[test]
fn helpers() {
    assert_eq!(dir_prefixes("/a/b/c.php"), vec!["/a/", "/a/b/"]);
    assert_eq!(dir_prefixes("/a/b/"), vec!["/a/", "/a/b/"]);
    assert!(dir_prefixes("/").is_empty());
    assert!(is_static(&Url::parse("http://h/x/APP.JS?v=1").unwrap()));
    assert!(!is_static(&Url::parse("http://h/x/index.php").unwrap()));
    assert_eq!(origin(&Url::parse("https://h/x").unwrap()), "https://h:443");
    assert_eq!(
        origin(&Url::parse("http://[::1]:8080/").unwrap()),
        "http://[::1]:8080"
    );
    assert_eq!(truncate_utf8("éé", 3), "é");
}

/// End to end through the runner: a feed crawls, then injects a marker into every
/// discovered GET parameter and reports where it is reflected.
#[tokio::test]
async fn feed_crawls_then_injects_into_each_parameter() {
    let (base, s) = site(&[
        (
            "/",
            200,
            HTML,
            r#"<a href="/echo.php?a=1&b=2">e</a> <a href="/static.php?x=1">s</a>
                            <form action="/post.php" method="post"><input name="c"></form>"#,
        ),
        ("/echo.php", 200, HTML, "you sent {QUERY}"),
        ("/static.php", 200, HTML, "nothing"),
    ])
    .await;
    let yaml = r#"
uid: 5b7e0d1c-2a44-4f0e-9d3c-7e1a2b3c4d5e
name: crawl-inject
severity: info
confidence_base: 0.5
services: [http]
steps:
  - id: crawl
    action: http_crawl
    port: "{{port}}"
    store_as: crawl
  - id: probe
    action: http_request
    loop:
      over_expr: |
        let out = [];
        for e in crawl.endpoints.filter(|e| e.method == "GET") {
          for p in e.params.keys() { out.push(#{ path: e.path, param: p, q: with_param(e.params, p, "nctx'1") }); }
        }
        out
      var: point
    port: "{{port}}"
    path: "{{point.path}}?{{point.q}}"
    store_as: resp
  - id: reflected
    action: match
    condition: "resp.status == 200"
    source: resp.body
    pattern: "nctx%271"
    on_match:
      finding:
        title: "reflected"
        evidence: "{{point.path}} {{point.param}}"
        qod: 75
"#;
    let def: crate::model::test_def::TestDef = serde_saphyr::from_str(yaml).unwrap();
    let port = base.port().unwrap();
    let f = crate::engine::Runner::new(None)
        .run(&def, "127.0.0.1", Some(port), "http")
        .await
        .unwrap();
    let mut ev: Vec<String> = f
        .iter()
        .filter_map(|x| x.evidence.as_ref()?.response_excerpt.clone())
        .collect();
    ev.sort();
    assert_eq!(ev, vec!["/echo.php a", "/echo.php b"]);
    // The POST form was recorded but never submitted.
    assert!(!s.hits.lock().unwrap().iter().any(|h| h.starts_with("POST")));
}

/// A page with a huge, deeply nested link: ignored, and the crawl stays fast.
#[tokio::test]
async fn hostile_long_links_are_ignored() {
    let deep = format!(
        r#"<a href="/{}x.php">deep</a><a href="/ok.html">ok</a>"#,
        "a/".repeat(20_000)
    );
    let deep: &'static str = Box::leak(deep.into_boxed_str());
    let (base, _) = site(&[("/", 200, HTML, deep), ("/ok.html", 200, HTML, "ok")]).await;
    let started = Instant::now();
    let r = serde_json::to_value(crawl(&base, &CrawlConfig::default()).await).unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
    assert_eq!(paths(&r, "pages"), vec!["/", "/ok.html"]);
    assert!(r["dirs"].as_array().unwrap().is_empty());
}

/// A slow robots.txt can't hold the crawl past its time budget.
#[tokio::test]
async fn time_budget_bounds_robots_fetch() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // Accepts and never answers.
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = listener.accept().await {
            held.push(s);
        }
    });
    let cfg = CrawlConfig {
        time_budget_secs: 1,
        request_timeout_secs: 30,
        ..CrawlConfig::default()
    };
    let started = Instant::now();
    let r = crawl(&Url::parse(&format!("http://{addr}/")).unwrap(), &cfg).await;
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert!(!r.complete);
}

/// Many large pages: the stored result (with bodies) still fits the Rhai limits, and
/// bodies are only kept when the step asks for them.
#[tokio::test]
async fn large_site_result_is_usable_from_rhai() {
    let page = format!("<p>{}</p>", "y".repeat(40_000));
    let mut home = String::new();
    let mut pages: Vec<(&'static str, u16, &'static str, &'static str)> = Vec::new();
    let body: &'static str = Box::leak(page.into_boxed_str());
    for i in 0..80 {
        home.push_str(&format!(r#"<a href="/p{i}.php?id={i}">p</a>"#));
        let path: &'static str = Box::leak(format!("/p{i}.php").into_boxed_str());
        pages.push((path, 200, HTML, body));
    }
    let home: &'static str = Box::leak(home.into_boxed_str());
    pages.push(("/", 200, HTML, home));
    let (base, _) = site(&pages).await;
    let yaml = |bodies: bool| {
        format!(
            r#"
uid: 6a1d2c3b-4e5f-4a7b-8c9d-0e1f2a3b4c5d
name: big
severity: info
confidence_base: 0.5
steps:
  - id: crawl
    action: http_crawl
    bodies: {bodies}
    store_as: crawl
  - id: count
    action: script
    code: |
      let n = 0; let b = 0;
      for p in crawl.pages {{ n += 1; if type_of(p.body) == "string" {{ b += p.body.len(); }} }}
      `${{n}} ${{b}} ${{crawl.endpoints.len()}}`
    store_as: stats
  - id: report
    action: match
    source: stats
    pattern: "."
    on_match:
      finding:
        title: "stats"
        evidence: "{{{{stats}}}}"
        qod: 70
"#
        )
    };
    let port = base.port().unwrap();
    let runner = crate::engine::Runner::new(None);
    for (bodies, expect_bodies) in [(false, false), (true, true)] {
        let def: crate::model::test_def::TestDef = serde_saphyr::from_str(&yaml(bodies)).unwrap();
        let f = runner
            .run(&def, "127.0.0.1", Some(port), "http")
            .await
            .unwrap();
        let ev = f[0]
            .evidence
            .as_ref()
            .unwrap()
            .response_excerpt
            .clone()
            .unwrap();
        let parts: Vec<usize> = ev.split(' ').map(|x| x.parse().unwrap()).collect();
        assert_eq!(parts[0], 81, "{ev}");
        assert_eq!(parts[2], 80, "{ev}");
        if expect_bodies {
            assert!(parts[1] > 1_900_000, "{ev}");
        } else {
            assert_eq!(parts[1], 0, "{ev}");
        }
    }
}

/// The crawl identifies itself like `http_request` does (#13147: some
/// applications answer 500 to a request without a `User-Agent`).
#[tokio::test]
async fn crawl_sends_a_user_agent() {
    let app = Router::new().fallback(|req: Request| async move {
        match req.headers().get(header::USER_AGENT) {
            Some(v) if v == "noctis" => (StatusCode::OK, "<h1>ok</h1>"),
            _ => (StatusCode::INTERNAL_SERVER_ERROR, ""),
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    let r = serde_json::to_value(crawl(&base, &CrawlConfig::default()).await).unwrap();
    assert_eq!(r["pages"][0]["status"], 200, "{r}");
}
