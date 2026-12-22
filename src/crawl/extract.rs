//! Pure extraction helpers for the crawler: links, forms, robots.txt and sitemap
//! entries. No I/O, so every rule is unit-tested on canned documents.

use indexmap::IndexMap;
use scraper::{Html, Selector};
use url::Url;

/// A form found on a page: where it submits, how, and its named fields with their
/// default values (the first `<option>` of a `<select>`, a textarea's text…).
#[derive(Debug, Clone, PartialEq)]
pub struct Form {
    pub action: Url,
    pub method: String,
    pub params: IndexMap<String, String>,
}

/// Everything one HTML page points at, resolved against the page URL (or its
/// `<base href>`). Nothing is filtered by scope here.
#[derive(Debug, Default, Clone)]
pub struct PageLinks {
    /// Navigation targets: `a`, `area`, `frame`, `iframe` (fetched by the crawler).
    pub links: Vec<Url>,
    /// Sub-resources: `script`, `link`, `img`, `embed`, `object`, `source` (recorded, never fetched).
    pub assets: Vec<Url>,
    pub forms: Vec<Form>,
}

fn sel(s: &str) -> Selector {
    Selector::parse(s).expect("static selector")
}

/// Resolve `raw` against `base`; `None` for empty, fragment-only and non-http(s) targets
/// (`mailto:`, `javascript:`, `data:`…). The fragment is always dropped.
pub fn resolve(base: &Url, raw: &str) -> Option<Url> {
    let raw = raw.trim();
    if raw.is_empty() || raw.starts_with('#') {
        return None;
    }
    let mut u = base.join(raw).ok()?;
    if u.scheme() != "http" && u.scheme() != "https" {
        return None;
    }
    u.set_fragment(None);
    Some(u)
}

/// Extract links, sub-resources and forms from an HTML document served at `page`.
pub fn extract(page: &Url, html: &str) -> PageLinks {
    let doc = Html::parse_document(html);
    let base = doc
        .select(&sel("base[href]"))
        .next()
        .and_then(|b| b.value().attr("href"))
        .and_then(|h| resolve(page, h))
        .unwrap_or_else(|| page.clone());

    let mut out = PageLinks::default();
    for (selector, attr) in [
        ("a[href]", "href"),
        ("area[href]", "href"),
        ("frame[src]", "src"),
        ("iframe[src]", "src"),
    ] {
        for el in doc.select(&sel(selector)) {
            if let Some(u) = el.value().attr(attr).and_then(|v| resolve(&base, v)) {
                out.links.push(u);
            }
        }
    }
    for (selector, attr) in [
        ("script[src]", "src"),
        ("link[href]", "href"),
        ("img[src]", "src"),
        ("embed[src]", "src"),
        ("object[data]", "data"),
        ("source[src]", "src"),
    ] {
        for el in doc.select(&sel(selector)) {
            if let Some(u) = el.value().attr(attr).and_then(|v| resolve(&base, v)) {
                out.assets.push(u);
            }
        }
    }

    let field_sel = sel("input[name], select[name], textarea[name], button[name]");
    let option_sel = sel("option");
    for form in doc.select(&sel("form")) {
        let action = form
            .value()
            .attr("action")
            .filter(|a| !a.trim().is_empty())
            .and_then(|a| resolve(&base, a))
            .unwrap_or_else(|| {
                let mut u = page.clone();
                u.set_fragment(None);
                u
            });
        let method = match form
            .value()
            .attr("method")
            .map(|m| m.trim().to_ascii_uppercase())
        {
            Some(m) if m == "POST" => "POST".to_string(),
            _ => "GET".to_string(),
        };
        let mut params = IndexMap::new();
        for field in form.select(&field_sel) {
            let v = field.value();
            let Some(name) = v.attr("name").map(str::trim).filter(|n| !n.is_empty()) else {
                continue;
            };
            let value = match v.name() {
                "select" => field
                    .select(&option_sel)
                    .find(|o| o.value().attr("selected").is_some())
                    .or_else(|| field.select(&option_sel).next())
                    .map(|o| {
                        o.value()
                            .attr("value")
                            .map(str::to_string)
                            .unwrap_or_else(|| o.text().collect::<String>().trim().to_string())
                    })
                    .unwrap_or_default(),
                "textarea" => field.text().collect::<String>(),
                _ => v.attr("value").unwrap_or_default().to_string(),
            };
            // First occurrence wins (radio groups, repeated hidden fields).
            params.entry(name.to_string()).or_insert(value);
        }
        out.forms.push(Form {
            action,
            method,
            params,
        });
    }
    out
}

/// Query parameters of `u` as an ordered name → value map (first occurrence wins).
pub fn query_params(u: &Url) -> IndexMap<String, String> {
    let mut m = IndexMap::new();
    for (k, v) in u.query_pairs() {
        if !k.is_empty() {
            m.entry(k.into_owned()).or_insert_with(|| v.into_owned());
        }
    }
    m
}

/// Paths named by a robots.txt: `(allow_and_disallow_paths, disallowed_for_all, sitemaps)`.
/// Every `Allow` / `Disallow` path is a discovery seed; `disallowed_for_all` holds the
/// `Disallow` prefixes of the `User-agent: *` group, for `respect_robots`. Wildcards
/// (`*`, `$`) end the usable prefix.
pub fn parse_robots(text: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut seeds = Vec::new();
    let mut disallowed = Vec::new();
    let mut sitemaps = Vec::new();
    let mut star_group = false;
    let mut in_agents = false;
    for raw in text.lines() {
        let line = raw.split('#').next().unwrap_or("").trim();
        let Some((key, value)) = line.split_once(':') else {
            continue;
        };
        let key = key.trim().to_ascii_lowercase();
        let value = value.trim();
        match key.as_str() {
            "user-agent" => {
                if !in_agents {
                    star_group = false;
                }
                in_agents = true;
                if value == "*" {
                    star_group = true;
                }
            }
            "allow" | "disallow" => {
                in_agents = false;
                let prefix: String = value
                    .chars()
                    .take_while(|c| *c != '*' && *c != '$')
                    .collect();
                if !prefix.starts_with('/') {
                    continue;
                }
                seeds.push(prefix.clone());
                if key == "disallow" && star_group && !prefix.is_empty() {
                    disallowed.push(prefix);
                }
            }
            "sitemap" => {
                // "Sitemap: https://…" — split_once cut at the scheme's colon.
                let full = line[line.find(':').map(|i| i + 1).unwrap_or(0)..].trim();
                sitemaps.push(full.to_string());
            }
            _ => in_agents = false,
        }
    }
    (seeds, disallowed, sitemaps)
}

/// `<loc>` entries of a sitemap (or sitemap index) document.
pub fn parse_sitemap(xml: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(start) = rest.find("<loc>") {
        rest = &rest[start + 5..];
        let Some(end) = rest.find("</loc>") else {
            break;
        };
        let loc = rest[..end].trim();
        let loc = loc
            .strip_prefix("<![CDATA[")
            .and_then(|l| l.strip_suffix("]]>"))
            .unwrap_or(loc)
            .trim()
            .replace("&amp;", "&");
        if !loc.is_empty() {
            out.push(loc);
        }
        rest = &rest[end + 6..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn links_assets_and_forms() {
        let html = r##"<html><head><link rel=stylesheet href="/s.css">
            <script src="https://cdn.example/x.js"></script></head><body>
            <a href="b.php?id=7&amp;x=1#top">b</a>
            <a href="mailto:a@b">mail</a><a href="javascript:void(0)">js</a><a href="#frag">f</a>
            <iframe src="/frame.html"></iframe><img src="img/logo.png">
            <form action="/search" method="post">
              <input type="text" name="q" value="hi"><input type="hidden" name="tok" value="z">
              <select name="lang"><option value="en">EN</option><option value="fr" selected>FR</option></select>
              <textarea name="msg">hello</textarea><input type="submit" value="Go">
              <input name="q" value="dup">
            </form>
            <form><input name="page" value="2"></form>
            </body></html>"##;
        let p = extract(&u("http://h:8080/dir/index.php"), html);
        let links: Vec<String> = p.links.iter().map(|l| l.to_string()).collect();
        assert_eq!(
            links,
            vec![
                "http://h:8080/dir/b.php?id=7&x=1",
                "http://h:8080/frame.html"
            ]
        );
        let assets: Vec<String> = p.assets.iter().map(|l| l.to_string()).collect();
        assert_eq!(
            assets,
            vec![
                "https://cdn.example/x.js",
                "http://h:8080/s.css",
                "http://h:8080/dir/img/logo.png"
            ]
        );
        assert_eq!(p.forms.len(), 2);
        let f = &p.forms[0];
        assert_eq!(f.action.as_str(), "http://h:8080/search");
        assert_eq!(f.method, "POST");
        let params: Vec<(&str, &str)> = f
            .params
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_eq!(
            params,
            vec![("q", "hi"), ("tok", "z"), ("lang", "fr"), ("msg", "hello")]
        );
        // No action: submits to the page itself, GET by default.
        assert_eq!(p.forms[1].action.as_str(), "http://h:8080/dir/index.php");
        assert_eq!(p.forms[1].method, "GET");
    }

    #[test]
    fn base_href_rebases_relative_links() {
        let p = extract(
            &u("http://h/a/b/c.html"),
            r#"<base href="/root/"><a href="x.php">x</a>"#,
        );
        assert_eq!(p.links[0].as_str(), "http://h/root/x.php");
    }

    #[test]
    fn query_params_first_wins() {
        let q = query_params(&u("http://h/p?a=1&b=&a=2&=x&c=%27"));
        let v: Vec<(&str, &str)> = q.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        assert_eq!(v, vec![("a", "1"), ("b", ""), ("c", "'")]);
    }

    #[test]
    fn robots_seeds_star_group_and_sitemaps() {
        let txt = "User-agent: Googlebot\nDisallow: /nogoogle/\n\n\
                   User-agent: *\nDisallow: /admin/ # private\nDisallow: /tmp/*.bak\nAllow: /public$\n\
                   Disallow:\nSitemap: https://h/sitemap.xml\n";
        let (seeds, dis, maps) = parse_robots(txt);
        assert_eq!(seeds, vec!["/nogoogle/", "/admin/", "/tmp/", "/public"]);
        assert_eq!(dis, vec!["/admin/", "/tmp/"]);
        assert_eq!(maps, vec!["https://h/sitemap.xml"]);
    }

    #[test]
    fn sitemap_locs() {
        let xml = "<urlset><url><loc> http://h/a?x=1&amp;y=2 </loc></url>\
                   <url><loc><![CDATA[http://h/b]]></loc></url></urlset>";
        assert_eq!(parse_sitemap(xml), vec!["http://h/a?x=1&y=2", "http://h/b"]);
    }
}
