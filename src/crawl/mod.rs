//! Web crawler behind the `http_crawl` step (#7253).
//!
//! Starting from `/` (plus the paths named by `robots.txt` and `sitemap.xml`), it fetches
//! pages of one origin (same scheme, host and port) breadth-first, follows links, frames
//! and redirects, records forms and query parameters, and stops at the first limit hit:
//! depth, page count or time budget. It only sends GET requests, never submits a form and
//! never runs JavaScript. Feeds read the result (pages, endpoints, directories) and loop
//! over it with `loop: over_expr:`.
//!
//! One crawl runs per origin and scan: [`CrawlCache`] hands every feed of the scan the
//! same result, computed by the first feed that asks.

pub mod extract;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use indexmap::IndexMap;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{OnceCell, Semaphore};
use tokio::task::JoinSet;
use url::Url;
use validator::Validate;

/// Bytes of a reply read at most (the rest is dropped); enough for any HTML page.
const MAX_READ_BYTES: usize = 1024 * 1024;
/// Bytes of a page body kept in the result.
const MAX_BODY_BYTES: usize = 32 * 1024;
/// Bytes of page bodies kept in one result, over all pages: the result is copied into
/// every feed that reads it, so later pages keep their metadata but no body.
const MAX_TOTAL_BODY_BYTES: usize = 2 * 1024 * 1024;
/// Longer URLs are ignored (a hostile page can't make the crawl build huge paths).
const MAX_URL_LEN: usize = 2048;
/// Directory levels recorded per path.
const MAX_DIR_DEPTH: usize = 16;
const MAX_DIRS: usize = 1000;
/// Links, sub-resources and forms read per page.
const MAX_LINKS_PER_PAGE: usize = 500;
const MAX_FORMS_PER_PAGE: usize = 50;
/// Bytes kept of a parameter value or a redirect target.
const MAX_VALUE_LEN: usize = 256;
const MAX_ENDPOINTS: usize = 1000;
const MAX_ASSETS: usize = 1000;
const MAX_EXTERNAL: usize = 500;
const MAX_SITEMAP_LOCS: usize = 500;
const MAX_SITEMAPS: usize = 3;

/// File extensions of sub-resources: recorded under `assets`, never fetched.
const STATIC_EXTENSIONS: &[&str] = &[
    "css", "js", "mjs", "map", "png", "jpg", "jpeg", "gif", "bmp", "ico", "svg", "webp", "avif",
    "tif", "tiff", "woff", "woff2", "ttf", "otf", "eot", "mp3", "mp4", "m4a", "avi", "mov", "mkv",
    "webm", "ogg", "wav", "flv", "swf", "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt",
    "ods", "zip", "gz", "tgz", "bz2", "xz", "7z", "rar", "tar", "jar", "war", "iso", "exe", "msi",
    "dmg", "apk", "deb", "rpm", "bin",
];

fn default_true() -> bool {
    true
}
fn default_max_depth() -> u32 {
    3
}
fn default_max_pages() -> usize {
    150
}
fn default_time_budget() -> u64 {
    60
}
fn default_concurrency() -> usize {
    4
}
fn default_request_timeout() -> u64 {
    10
}
fn default_exclude() -> Vec<String> {
    [
        "logout", "logoff", "signout", "sign-out", "sign_out", "delete", "remove", "destroy",
        "reset", "shutdown", "reboot", "restart",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Crawl limits, from the scan request's `crawl:` field. Every field has a default, so
/// an absent `crawl:` crawls (lazily, only for feeds that ask) with these values.
#[derive(Debug, Clone, Deserialize, Serialize, Validate)]
pub struct CrawlConfig {
    /// `false`: no request is sent; `http_crawl` stores an empty result.
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Link hops followed from the start page (`/` is depth 0).
    #[validate(range(max = 10, message = "crawl.max_depth must be at most 10"))]
    #[serde(default = "default_max_depth")]
    pub max_depth: u32,
    /// Pages fetched at most.
    #[validate(range(
        min = 1,
        max = 5000,
        message = "crawl.max_pages must be between 1 and 5000"
    ))]
    #[serde(default = "default_max_pages")]
    pub max_pages: usize,
    /// Wall-clock budget of the whole crawl, in seconds.
    #[validate(range(
        min = 1,
        max = 3600,
        message = "crawl.time_budget_secs must be between 1 and 3600"
    ))]
    #[serde(default = "default_time_budget")]
    pub time_budget_secs: u64,
    /// Requests in flight at once.
    #[validate(range(
        min = 1,
        max = 32,
        message = "crawl.concurrency must be between 1 and 32"
    ))]
    #[serde(default = "default_concurrency")]
    pub concurrency: usize,
    /// Timeout of one request, in seconds.
    #[validate(range(
        min = 1,
        max = 120,
        message = "crawl.request_timeout_secs must be between 1 and 120"
    ))]
    #[serde(default = "default_request_timeout")]
    pub request_timeout_secs: u64,
    /// Skip the paths `robots.txt` disallows for every agent. By default they are crawled
    /// (and used as seeds), as a security scanner does.
    #[serde(default)]
    pub respect_robots: bool,
    /// Case-insensitive substrings of path + query never requested (state-changing links).
    /// Setting it replaces the default list.
    #[serde(default = "default_exclude")]
    pub exclude: Vec<String>,
}

impl Default for CrawlConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            max_depth: default_max_depth(),
            max_pages: default_max_pages(),
            time_budget_secs: default_time_budget(),
            concurrency: default_concurrency(),
            request_timeout_secs: default_request_timeout(),
            respect_robots: false,
            exclude: default_exclude(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Page {
    /// Path and query, as requested (`/a/b.php?id=1`).
    pub path: String,
    pub status: u16,
    pub content_type: Option<String>,
    pub depth: u32,
    /// The first 32 KiB of a text body (HTML, script, XML, JSON, plain text), as lossy
    /// UTF-8; `None` for other types, or once the result holds 2 MiB of bodies.
    pub body: Option<String>,
    /// `Location` of a redirect reply.
    pub location: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Endpoint {
    /// Path without the query.
    pub path: String,
    /// `GET` or `POST`.
    pub method: String,
    /// Parameter name → the value seen (link query, form default).
    pub params: IndexMap<String, String>,
    /// `link` (a URL with a query) or `form`.
    pub source: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct Dir {
    /// Directory path, ending with `/`.
    pub path: String,
    /// Status of `GET <dir>` when the crawl requested it (`401`/`403` = protected).
    pub status: Option<u16>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CrawlResult {
    pub enabled: bool,
    /// `false` when a limit (pages, time) stopped the crawl with links left to follow.
    pub complete: bool,
    /// `scheme://host:port` crawled.
    pub base: String,
    pub pages: Vec<Page>,
    pub endpoints: Vec<Endpoint>,
    pub dirs: Vec<Dir>,
    /// In-scope sub-resources (scripts, styles, images, archives…), never fetched.
    pub assets: Vec<String>,
    /// Absolute URLs on other origins the pages link to or load (e.g. third-party scripts).
    pub external: Vec<String>,
    /// Requests that got no reply (timeout, reset, TLS failure).
    pub errors: usize,
    pub duration_ms: u64,
}

impl CrawlResult {
    fn empty(base: &Url, enabled: bool) -> Self {
        Self {
            enabled,
            complete: !enabled,
            base: origin(base),
            pages: Vec::new(),
            endpoints: Vec::new(),
            dirs: Vec::new(),
            assets: Vec::new(),
            external: Vec::new(),
            errors: 0,
            duration_ms: 0,
        }
    }
}

/// `scheme://host:port` of `u`, with the port always written.
pub fn origin(u: &Url) -> String {
    format!(
        "{}://{}:{}",
        u.scheme(),
        u.host_str()
            .map(|h| if h.contains(':') && !h.starts_with('[') {
                format!("[{h}]")
            } else {
                h.to_string()
            })
            .unwrap_or_default(),
        u.port_or_known_default().unwrap_or(0)
    )
}

fn same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

/// Path + query of `u` — the crawl's identity of a page.
fn path_query(u: &Url) -> String {
    match u.query() {
        Some(q) => format!("{}?{q}", u.path()),
        None => u.path().to_string(),
    }
}

fn is_static(u: &Url) -> bool {
    let last = u.path().rsplit('/').next().unwrap_or("");
    match last.rsplit_once('.') {
        Some((_, ext)) => STATIC_EXTENSIONS.contains(&ext.to_ascii_lowercase().as_str()),
        None => false,
    }
}

fn is_text(content_type: Option<&str>) -> bool {
    match content_type {
        None => true,
        Some(ct) => {
            let ct = ct.to_ascii_lowercase();
            ct.starts_with("text/")
                || ct.contains("html")
                || ct.contains("xml")
                || ct.contains("json")
                || ct.contains("javascript")
        }
    }
}

fn looks_like_html(content_type: Option<&str>, body: &str) -> bool {
    match content_type {
        Some(ct) if ct.to_ascii_lowercase().contains("html") => true,
        Some(ct) if !ct.trim().is_empty() && !ct.to_ascii_lowercase().starts_with("text/plain") => {
            false
        }
        _ => body.trim_start().starts_with('<'),
    }
}

/// Every directory prefix of `path` (`/a/b/c.php` → `/a/`, `/a/b/`), the root excluded.
fn dir_prefixes(path: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut acc = String::from("/");
    let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    // The last segment is a file (or empty for a path ending with `/`).
    for seg in parts[..parts.len().saturating_sub(1)]
        .iter()
        .take(MAX_DIR_DEPTH)
    {
        if seg.is_empty() {
            continue;
        }
        acc.push_str(seg);
        acc.push('/');
        out.push(acc.clone());
    }
    out
}

struct Fetched {
    url: Url,
    depth: u32,
    status: u16,
    content_type: Option<String>,
    location: Option<String>,
    body: String,
}

async fn fetch(client: &reqwest::Client, url: Url, depth: u32) -> Option<Fetched> {
    let mut resp = client.get(url.clone()).send().await.ok()?;
    let status = resp.status().as_u16();
    let header = |name: reqwest::header::HeaderName| {
        resp.headers()
            .get(name)
            .and_then(|v| v.to_str().ok())
            .map(str::to_string)
    };
    let content_type = header(reqwest::header::CONTENT_TYPE);
    let location = header(reqwest::header::LOCATION);
    let mut bytes = Vec::new();
    while bytes.len() < MAX_READ_BYTES {
        match resp.chunk().await {
            Ok(Some(c)) => bytes.extend_from_slice(&c),
            Ok(None) => break,
            // A reply cut mid-body still counts as a reply.
            Err(_) => break,
        }
    }
    bytes.truncate(MAX_READ_BYTES);
    let body = crate::checks::http::decode_body(&bytes, content_type.as_deref());
    Some(Fetched {
        url,
        depth,
        status,
        content_type,
        location,
        body,
    })
}

fn truncate_utf8(s: &str, max: usize) -> String {
    if s.len() <= max {
        return s.to_string();
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

/// Accumulates what the crawl saw; only the frontier logic touches the network.
struct State<'a> {
    cfg: &'a CrawlConfig,
    base: Url,
    disallowed: Vec<String>,
    seen: HashSet<String>,
    pages: Vec<Page>,
    endpoints: Vec<Endpoint>,
    endpoint_keys: HashSet<String>,
    assets: Vec<String>,
    asset_set: HashSet<String>,
    external: Vec<String>,
    external_set: HashSet<String>,
    dirs: HashSet<String>,
    body_bytes: usize,
    errors: usize,
    /// A cap (pages queued, dirs, links per page) dropped something.
    truncated: bool,
}

impl<'a> State<'a> {
    fn excluded(&self, u: &Url) -> bool {
        let pq = path_query(u).to_ascii_lowercase();
        if self
            .cfg
            .exclude
            .iter()
            .any(|x| !x.is_empty() && pq.contains(&x.to_ascii_lowercase()))
        {
            return true;
        }
        self.cfg.respect_robots && self.disallowed.iter().any(|d| u.path().starts_with(d))
    }

    fn add_dirs(&mut self, path: &str) {
        for d in dir_prefixes(path) {
            if self.dirs.len() >= MAX_DIRS {
                self.truncated = true;
                return;
            }
            self.dirs.insert(d);
        }
    }

    fn add_external(&mut self, u: &Url) {
        let s = u.to_string();
        if self.external.len() < MAX_EXTERNAL && self.external_set.insert(s.clone()) {
            self.external.push(s);
        }
    }

    fn add_asset(&mut self, u: &Url) {
        let p = path_query(u);
        self.add_dirs(u.path());
        if self.assets.len() < MAX_ASSETS && self.asset_set.insert(p.clone()) {
            self.assets.push(p);
        }
    }

    fn add_endpoint(
        &mut self,
        u: &Url,
        method: &str,
        params: IndexMap<String, String>,
        source: &str,
    ) {
        if params.is_empty() || self.endpoints.len() >= MAX_ENDPOINTS {
            return;
        }
        let mut names: Vec<&String> = params.keys().collect();
        names.sort();
        let key = format!("{method} {} {names:?}", u.path());
        if self.endpoint_keys.insert(key) {
            let params = params
                .into_iter()
                .map(|(k, v)| (k, truncate_utf8(&v, MAX_VALUE_LEN)))
                .collect();
            self.endpoints.push(Endpoint {
                path: u.path().to_string(),
                method: method.to_string(),
                params,
                source: source.to_string(),
            });
        }
    }

    /// Record a discovered navigation target; returns it when it should be fetched.
    fn discover(&mut self, u: Url, depth: u32) -> Option<(Url, u32)> {
        if u.as_str().len() > MAX_URL_LEN {
            return None;
        }
        if !same_origin(&u, &self.base) {
            self.add_external(&u);
            return None;
        }
        if self.excluded(&u) {
            return None;
        }
        let params = extract::query_params(&u);
        if !params.is_empty() {
            self.add_endpoint(&u, "GET", params, "link");
        }
        if is_static(&u) {
            self.add_asset(&u);
            return None;
        }
        self.add_dirs(u.path());
        if depth > self.cfg.max_depth {
            return None;
        }
        let key = path_query(&u);
        if self.seen.contains(&key) {
            return None;
        }
        // Never queue more pages than the crawl may fetch.
        if self.seen.len() >= self.cfg.max_pages {
            self.truncated = true;
            return None;
        }
        self.seen.insert(key);
        Some((u, depth))
    }

    /// Record a fetched page and return the targets it points at, one hop deeper.
    fn record(&mut self, f: Fetched) -> Vec<(Url, u32)> {
        let keep_body =
            is_text(f.content_type.as_deref()) && self.body_bytes < MAX_TOTAL_BODY_BYTES;
        let body = keep_body.then(|| {
            let b = truncate_utf8(
                &f.body,
                MAX_BODY_BYTES.min(MAX_TOTAL_BODY_BYTES - self.body_bytes),
            );
            self.body_bytes += b.len();
            b
        });
        self.pages.push(Page {
            path: path_query(&f.url),
            status: f.status,
            content_type: f.content_type.clone(),
            depth: f.depth,
            body,
            location: f
                .location
                .as_deref()
                .map(|l| truncate_utf8(l, MAX_VALUE_LEN)),
        });

        let next = f.depth + 1;
        let mut out = Vec::new();
        if let Some(loc) = f
            .location
            .as_deref()
            .filter(|_| (300..400).contains(&f.status))
        {
            if let Some(u) = extract::resolve(&f.url, loc) {
                // A redirect is the same page moved: it does not cost a hop.
                out.extend(self.discover(u, f.depth));
            }
        }
        // Directories of this page, so their status (401/403…) gets known.
        for d in dir_prefixes(f.url.path()) {
            if let Ok(u) = self.base.join(&d) {
                out.extend(self.discover(u, next));
            }
        }
        if !looks_like_html(f.content_type.as_deref(), &f.body) {
            return out;
        }
        let links = extract::extract(&f.url, &f.body);
        if links.links.len() > MAX_LINKS_PER_PAGE
            || links.assets.len() > MAX_LINKS_PER_PAGE
            || links.forms.len() > MAX_FORMS_PER_PAGE
        {
            self.truncated = true;
        }
        for a in links.assets.into_iter().take(MAX_LINKS_PER_PAGE) {
            if a.as_str().len() > MAX_URL_LEN {
                continue;
            }
            if same_origin(&a, &self.base) {
                self.add_asset(&a);
            } else {
                self.add_external(&a);
            }
        }
        for form in links.forms.into_iter().take(MAX_FORMS_PER_PAGE) {
            if form.action.as_str().len() > MAX_URL_LEN {
                continue;
            }
            if !same_origin(&form.action, &self.base) {
                self.add_external(&form.action);
                continue;
            }
            if self.excluded(&form.action) {
                continue;
            }
            let mut params = extract::query_params(&form.action);
            params.extend(form.params);
            self.add_endpoint(&form.action, &form.method, params, "form");
            // The form's target page itself (no fields submitted).
            let mut target = form.action.clone();
            target.set_query(None);
            out.extend(self.discover(target, next));
        }
        for l in links.links.into_iter().take(MAX_LINKS_PER_PAGE) {
            out.extend(self.discover(l, next));
        }
        out
    }

    fn finish(self, complete: bool, duration_ms: u64) -> CrawlResult {
        let status: HashMap<&str, u16> = self
            .pages
            .iter()
            .map(|p| (p.path.as_str(), p.status))
            .collect();
        let mut dirs: Vec<Dir> = self
            .dirs
            .iter()
            .map(|d| Dir {
                path: d.clone(),
                status: status.get(d.as_str()).copied(),
            })
            .collect();
        dirs.sort_by(|a, b| a.path.cmp(&b.path));
        CrawlResult {
            enabled: true,
            complete: complete && !self.truncated,
            base: origin(&self.base),
            pages: self.pages,
            endpoints: self.endpoints,
            dirs,
            assets: self.assets,
            external: self.external,
            errors: self.errors,
            duration_ms,
        }
    }
}

fn client(cfg: &CrawlConfig) -> reqwest::Client {
    reqwest::Client::builder()
        .user_agent(crate::checks::http::DEFAULT_USER_AGENT)
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(cfg.request_timeout_secs))
        // The crawl is shared by every feed; certificate validity is a separate check.
        .danger_accept_invalid_certs(true)
        .http1_only()
        .build()
        .expect("static reqwest client config")
}

/// Crawl the origin of `base` within `cfg`'s limits.
pub async fn crawl(base: &Url, cfg: &CrawlConfig) -> CrawlResult {
    if !cfg.enabled {
        return CrawlResult::empty(base, false);
    }
    let start = Instant::now();
    let deadline = start + Duration::from_secs(cfg.time_budget_secs);
    let client = client(cfg);
    let mut root = base.clone();
    root.set_path("/");
    root.set_query(None);
    root.set_fragment(None);

    let mut st = State {
        cfg,
        base: root.clone(),
        disallowed: Vec::new(),
        seen: HashSet::new(),
        pages: Vec::new(),
        endpoints: Vec::new(),
        endpoint_keys: HashSet::new(),
        assets: Vec::new(),
        asset_set: HashSet::new(),
        external: Vec::new(),
        external_set: HashSet::new(),
        dirs: HashSet::new(),
        body_bytes: 0,
        errors: 0,
        truncated: false,
    };

    // Seeds: robots.txt paths and sitemap entries (depth 1), then `/` (depth 0).
    let mut seeds: Vec<(Url, u32)> = Vec::new();
    let mut sitemap_urls = vec![root.join("/sitemap.xml").expect("static path")];
    let robots = fetch(&client, root.join("/robots.txt").expect("static path"), 0);
    if let Ok(Some(r)) = tokio::time::timeout_at(deadline.into(), robots).await {
        if r.status == 200 {
            let (paths, disallowed, maps) = extract::parse_robots(&r.body);
            st.disallowed = disallowed;
            for p in paths {
                if let Ok(u) = root.join(&p) {
                    seeds.push((u, 1));
                }
            }
            sitemap_urls.extend(maps.iter().filter_map(|m| Url::parse(m).ok()));
        }
    }
    let mut locs = Vec::new();
    for sm in sitemap_urls
        .into_iter()
        .filter(|u| same_origin(u, &root))
        .take(MAX_SITEMAPS)
    {
        if Instant::now() >= deadline {
            break;
        }
        if let Ok(Some(r)) = tokio::time::timeout_at(deadline.into(), fetch(&client, sm, 0)).await {
            if r.status == 200 {
                locs.extend(extract::parse_sitemap(&r.body));
            }
        }
    }
    for loc in locs.into_iter().take(MAX_SITEMAP_LOCS) {
        if let Ok(u) = Url::parse(&loc) {
            seeds.push((u, 1));
        }
    }

    let mut frontier: Vec<(Url, u32)> = st.discover(root.clone(), 0).into_iter().collect();
    for (u, d) in seeds {
        frontier.extend(st.discover(u, d));
    }

    let sem = Arc::new(Semaphore::new(cfg.concurrency));
    let mut complete = true;
    while !frontier.is_empty() {
        let room = cfg.max_pages.saturating_sub(st.pages.len() + st.errors);
        if room == 0 || Instant::now() >= deadline {
            complete = false;
            break;
        }
        // Shallowest first, so a page limit cuts the deepest links.
        frontier.sort_by_key(|(_, d)| *d);
        let rest = if frontier.len() > room {
            complete = false;
            frontier.split_off(room)
        } else {
            Vec::new()
        };
        let mut set = JoinSet::new();
        for (u, d) in std::mem::take(&mut frontier) {
            let client = client.clone();
            let sem = sem.clone();
            set.spawn(async move {
                let _permit = sem.acquire_owned().await.expect("semaphore never closed");
                (u.clone(), fetch(&client, u, d).await)
            });
        }
        let mut done = Vec::new();
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left, set.join_next()).await {
                Ok(Some(Ok(r))) => done.push(r),
                Ok(Some(Err(_))) => st.errors += 1,
                Ok(None) => break,
                Err(_) => {
                    // Budget spent: drop what is still in flight.
                    set.abort_all();
                    complete = false;
                    break;
                }
            }
        }
        // Deterministic order whatever the reply timing.
        done.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));
        frontier = rest;
        for (_, r) in done {
            match r {
                Some(f) => frontier.extend(st.record(f)),
                None => st.errors += 1,
            }
        }
        if !complete && Instant::now() >= deadline {
            break;
        }
    }
    if !frontier.is_empty() {
        complete = false;
    }
    st.finish(complete, start.elapsed().as_millis() as u64)
}

/// One crawl per origin and scan, shared by every feed of the scan.
pub struct CrawlCache {
    cfg: CrawlConfig,
    cells: std::sync::Mutex<HashMap<String, Arc<OnceCell<Arc<Value>>>>>,
}

impl CrawlCache {
    pub fn new(cfg: CrawlConfig) -> Self {
        Self {
            cfg,
            cells: std::sync::Mutex::new(HashMap::new()),
        }
    }

    /// The crawl result of `base`'s origin as JSON: crawled by the first caller, the
    /// others wait for it.
    pub async fn get(&self, base: &Url) -> Arc<Value> {
        let cell = {
            let mut cells = self.cells.lock().expect("crawl cache lock");
            cells.entry(origin(base)).or_default().clone()
        };
        cell.get_or_init(|| async {
            let r = crawl(base, &self.cfg).await;
            tracing::info!(
                base = %r.base,
                pages = r.pages.len(),
                endpoints = r.endpoints.len(),
                complete = r.complete,
                duration_ms = r.duration_ms,
                "crawl finished"
            );
            Arc::new(serde_json::to_value(&r).expect("crawl result serializes"))
        })
        .await
        .clone()
    }
}

#[cfg(test)]
mod tests;
