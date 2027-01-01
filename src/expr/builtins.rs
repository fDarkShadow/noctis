//! String, regex and byte builtin functions for the noctis feed engine.
//!
//! These are registered into the Rhai engine so feed authors can manipulate request
//! and response data directly inside `script` steps and `condition:` expressions —
//! extracting captures, filtering lines, slicing, hex/byte conversions and the like.
//! Pure functions only — no I/O, no new dependencies (std + the existing `regex`
//! crate). See issue #331 / epic #330.
//!
//! Regex functions take an unanchored (partial) pattern; `icase` toggles
//! case-insensitivity. Where a function has an optional `icase` argument, both
//! arities are registered.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::LazyLock;

use regex::{Regex, RegexBuilder};
use rhai::{Array, Dynamic, Engine, Map};

/// Compiled patterns a thread keeps; the cache is emptied when it is full.
const REGEX_CACHE_SIZE: usize = 64;

thread_local! {
    static REGEX_CACHE: RefCell<HashMap<(String, bool), Rc<Regex>>> = RefCell::default();
}

/// Compile `pattern`, or take it from the cache: a script calls the same pattern once
/// per line of a reply, and compiling costs far more than matching.
/// The same `Regex` is shared, not cloned: a clone starts with empty match caches.
fn compile(pattern: &str, icase: bool) -> Option<Rc<Regex>> {
    REGEX_CACHE.with_borrow_mut(|cache| {
        let key = (pattern.to_string(), icase);
        if let Some(re) = cache.get(&key) {
            return Some(re.clone());
        }
        let re = RegexBuilder::new(pattern)
            .case_insensitive(icase)
            .build()
            .ok()
            .map(Rc::new)?;
        if cache.len() >= REGEX_CACHE_SIZE {
            cache.clear();
        }
        cache.insert(key, re.clone());
        Some(re)
    })
}

/// `eregmatch(pattern, string)` → `[full, group1, group2, …]`, or `[]` on no match /
/// bad pattern. Element 0 is the whole match and 1.. are the capture groups.
fn eregmatch(pattern: &str, string: &str, icase: bool) -> Array {
    match compile(pattern, icase) {
        Some(re) => match re.captures(string) {
            Some(caps) => caps
                .iter()
                .map(|m| m.map(|x| x.as_str()).unwrap_or("").into())
                .collect(),
            None => Array::new(),
        },
        None => Array::new(),
    }
}

/// `egrep(pattern, string)` → the lines of `string` that match, joined by "\n".
fn egrep(pattern: &str, string: &str, icase: bool) -> String {
    match compile(pattern, icase) {
        Some(re) => string
            .lines()
            .filter(|l| re.is_match(l))
            .collect::<Vec<_>>()
            .join("\n"),
        None => String::new(),
    }
}

fn ereg(pattern: &str, string: &str, icase: bool) -> bool {
    compile(pattern, icase)
        .map(|re| re.is_match(string))
        .unwrap_or(false)
}

fn ereg_replace(pattern: &str, replace: &str, string: &str, icase: bool) -> String {
    match compile(pattern, icase) {
        Some(re) => re.replace_all(string, replace).into_owned(),
        None => string.to_string(),
    }
}

/// `substr(s, start, end)` — `end` inclusive; `substr(s, start)` slices to the end.
fn substr_to_end(s: &str, start: i64) -> String {
    let bytes = s.as_bytes();
    let start = start.max(0) as usize;
    if start >= bytes.len() {
        return String::new();
    }
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

fn substr_range(s: &str, start: i64, end: i64) -> String {
    let bytes = s.as_bytes();
    let start = start.max(0) as usize;
    if start >= bytes.len() || end < start as i64 {
        return String::new();
    }
    let end = ((end as usize) + 1).min(bytes.len()); // inclusive -> exclusive, clamped
    String::from_utf8_lossy(&bytes[start..end]).into_owned()
}

fn chomp(s: &str) -> String {
    s.trim_end_matches(['\r', '\n', ' ', '\t']).to_string()
}

fn strstr(s: &str, needle: &str) -> String {
    match s.find(needle) {
        Some(i) => s[i..].to_string(),
        None => String::new(),
    }
}

fn stridx(s: &str, needle: &str) -> i64 {
    s.find(needle).map(|i| i as i64).unwrap_or(-1)
}

fn hexstr(s: &str) -> String {
    s.as_bytes().iter().map(|b| format!("{b:02x}")).collect()
}

fn ord(s: &str) -> i64 {
    s.as_bytes().first().map(|b| *b as i64).unwrap_or(0)
}

fn crap_n(n: i64) -> String {
    "X".repeat(n.max(0) as usize)
}

/// `crap(length, data)` → `data` repeated/truncated to exactly `length` bytes.
fn crap_data(n: i64, data: &str) -> String {
    let n = n.max(0) as usize;
    if data.is_empty() || n == 0 {
        return String::new();
    }
    data.bytes().cycle().take(n).map(|b| b as char).collect()
}

/// Percent-encode `s` for a query string or form body: RFC 3986 unreserved characters
/// (`A-Z a-z 0-9 - . _ ~`) are kept, every other byte becomes `%XX` (a space is `%20`).
fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// A map value as query text: a string as-is, `()` as empty, anything else via Display.
fn param_text(v: &Dynamic) -> String {
    if v.is_unit() {
        String::new()
    } else if let Some(s) = v.clone().try_cast::<String>() {
        s
    } else {
        v.to_string()
    }
}

/// Build an encoded query string (`a=1&b=2`) from `params` (name → value) with `name`
/// set to `value` — added when absent. Names come out sorted (Rhai maps are ordered),
/// so the same input always yields the same request. An array value repeats the name
/// (`k=a&k=b`); any other value is sent as its text.
fn with_param(params: Map, name: &str, value: Dynamic) -> String {
    let mut params = params;
    params.insert(name.into(), value);
    let mut pairs = Vec::new();
    for (k, v) in &params {
        let key = url_encode(k);
        match v.clone().try_cast::<Array>() {
            Some(items) => {
                for item in &items {
                    pairs.push(format!("{key}={}", url_encode(&param_text(item))));
                }
            }
            None => pairs.push(format!("{key}={}", url_encode(&param_text(v)))),
        }
    }
    pairs.join("&")
}

/// What a package revision printed in an SSH identification string, in `version.bind`, in the
/// PHP version (`PHP/7.0.33-0+deb9u6`) or in a MySQL / MariaDB greeting (passed as
/// `MySQL/<version>`) says about one flaw.
/// Distributions backport fixes and keep the upstream version, so a feed that compares the
/// upstream version has to ask before reporting:
/// - `"upstream"`: no distribution named, the version comparison stands;
/// - `"unfixed"`: a Debian / Raspbian / Ubuntu revision older than every fixed one;
/// - `"fixed"`: that revision carries the fix (or the release never had the flaw);
/// - `"unknown"`: a distribution that backports but prints no comparable revision (FreeBSD,
///   every distribution build of Exim, ProFTPD, Apache httpd and Samba, and a BIND version
///   that names a distribution without a revision, such as `9.16.50-Debian`).
///
/// `fixes` lists `<deb|ubuntu> <upstream version> <first fixed revision>` entries separated
/// by `;`, with `*` for "no revision of this version is affected". Raspbian counts as `deb`.
fn distro_backport(banner: &str, fixes: &str) -> String {
    static BANNER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"OpenSSH_([0-9][0-9.]*(?:p[0-9]+)?)[ _+-]+(Debian|Raspbian|Ubuntu|FreeBSD)([^\s]*)",
        )
        .expect("valid regex")
    });
    // Other servers name the distribution after their version, without a revision:
    // `Exim 4.95 Ubuntu`, `ProFTPD 1.3.5 Server (Debian)`, `Apache/2.4.6 (CentOS)`.
    static UNREVISED: LazyLock<Regex> = LazyLock::new(|| {
        const DISTROS: &str = "(?i:Debian|Raspbian|Ubuntu|FreeBSD|CentOS|Red[- ]?Hat|AlmaLinux|Rocky|\
             Amazon|Oracle|SUSE|openSUSE|Fedora|Mandrake|Mandriva|Mageia|Trustix|Turbolinux|Conectiva|\
             Scientific|CloudLinux|Springdale|White Box|Yellow Dog|Immunix|Vine|Gentoo)";
        // Apache names the distribution anywhere after its version: "(Unix) Debian/GNU".
        let named = r"(?:Exim |ProFTPD )[0-9][0-9A-Za-z._]*(?: Server)? +\(?(?:Linux/)?";
        let apache = r"Apache/[0-9][0-9A-Za-z._]*[^\r\n]*\b";
        // BIND: `9.11.4-P2-RedHat-9.11.4-26.P2.el7_9.16`, `9.16.23-RH`.
        let bind = r"^9\.[0-9]+\.[0-9]+[^ ]*-(?:RH\b|";
        // Mandrake's build has a product name of its own.
        let advx = "Apache-AdvancedExtranetServer/";
        // Samba's NativeLanMan names the distribution anywhere in its suffix:
        // `Samba 4.17.12-Debian`, `Samba 4.7.11-git.153.lp151-SUSE-oS15.1-x86_64`.
        let samba = r"Samba [0-9][0-9.]*-[^\r\n]*\b";
        let any =
            format!("{named}{DISTROS}|{apache}{DISTROS}|{advx}|{bind}{DISTROS})|{samba}{DISTROS}");
        Regex::new(&any).expect("valid regex")
    });
    // `version.bind` of a Debian / Ubuntu package: `9.18.28-1~deb12u2-Debian`.
    static BIND: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"^(9\.[0-9]+\.[0-9]+(?:-P[0-9]+)?)(?:-([0-9][^-]*))?",
            r"-(Debian|Raspbian|Ubuntu)$"
        ))
        .expect("valid regex")
    });
    // PHP puts the package revision in its own version: `PHP/7.2.24-0ubuntu0.18.04.1`,
    // `PHP/5.3.3-7+squeeze19`. A feed passes the token first, then the `Server` header.
    static PHP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^PHP/([0-9]+(?:\.[0-9]+)*)(?:-([0-9][0-9A-Za-z.+~]*))?").expect("valid regex")
    });
    static DISTRO: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?i)\b(Debian|Raspbian|Ubuntu|FreeBSD|CentOS|Red[- ]?Hat|AlmaLinux|Rocky|Amazon|Oracle|SUSE|openSUSE|Fedora|Mandrake|Mandriva|Mageia|Trustix|Turbolinux|Conectiva|Scientific|CloudLinux|Springdale|White Box|Yellow Dog|Immunix|Vine|Gentoo)",
        )
        .expect("valid regex")
    });
    // MySQL greeting of a distribution package: `5.0.51a-24+lenny5`, `5.0.32-Debian_7etch1-log`,
    // `10.5.11-MariaDB-1`, `4.0.24_Debian-10sarge2`. A feed passes it as `MySQL/<version>`.
    static MYSQL: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"^MySQL/([0-9]+\.[0-9]+\.[0-9]+[a-z]?)(?:-MariaDB)?",
            r"(?:(?:-|_Debian-)(?:Debian_)?([0-9][0-9A-Za-z.+~]*))?"
        ))
        .expect("valid regex")
    });
    static CODENAME: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            "~(etch|lenny|squeeze|wheezy|jessie|stretch|buster|bullseye|bookworm|trixie|forky|",
            "sid|lucid|precise|trusty|utopic|vivid|wily|xenial|yakkety|zesty|artful|bionic|",
            "cosmic|disco|eoan|focal|groovy|hirsute|impish|jammy|kinetic|lunar|mantic|noble|",
            "oracular|plucky|questing|resolute|saucy)$"
        ))
        .expect("valid regex")
    });
    let bind_revision;
    let (version, distribution, revision) = if let Some(c) = MYSQL.captures(banner) {
        let revision = c.get(2).map_or("", |m| m.as_str());
        // MariaDB.org builds (`+maria~`, or a revision ending in a release codename, such
        // as `1~jammy`, unlike Debian's and Ubuntu's MariaDB packages) ship each
        // upstream release as is.
        let vendor = banner.contains("+maria") || CODENAME.is_match(revision);
        if revision.is_empty() || vendor {
            let named = DISTRO.is_match(banner) && !vendor;
            return if named { "unknown" } else { "upstream" }.into();
        }
        let distribution = if revision.contains("ubuntu") {
            "Ubuntu"
        } else {
            "Debian"
        };
        (c.get(1).map(|m| m.as_str()), Some(distribution), revision)
    } else if let Some(c) = PHP.captures(banner) {
        let revision = c.get(2).map_or("", |m| m.as_str());
        // Third-party repositories (Sury, Dotdeb) ship each upstream release as is.
        if ["sury.org", "dotdeb", ".gbp"]
            .iter()
            .any(|m| banner.contains(m))
        {
            return "upstream".into();
        }
        if revision.is_empty() {
            let named = DISTRO.is_match(banner);
            return if named { "unknown" } else { "upstream" }.into();
        }
        let distribution = if revision.contains("ubuntu") {
            "Ubuntu"
        } else {
            "Debian"
        };
        (c.get(1).map(|m| m.as_str()), Some(distribution), revision)
    } else if let Some(c) = BIND.captures(banner) {
        let revision = c.get(2).map_or("", |m| m.as_str());
        // `version.bind` may print the `~` of a package revision as `_`.
        bind_revision = revision.replace('_', "~");
        (
            c.get(1).map(|m| m.as_str()),
            c.get(3).map(|m| m.as_str()),
            bind_revision.as_str(),
        )
    } else if let Some(c) = BANNER.captures(banner) {
        let suffix = c.get(3).map_or("", |m| m.as_str());
        (
            c.get(1).map(|m| m.as_str()),
            c.get(2).map(|m| m.as_str()),
            suffix.strip_prefix('-').unwrap_or(""),
        )
    } else {
        let backported = UNREVISED.is_match(banner);
        return if backported { "unknown" } else { "upstream" }.into();
    };
    let (Some(version), Some(distribution)) = (version, distribution) else {
        return "unknown".into();
    };
    let family = match distribution {
        "Debian" | "Raspbian" => "deb",
        "Ubuntu" => "ubuntu",
        _ => return "unknown".into(),
    };
    if !revision.starts_with(|c: char| c.is_ascii_digit()) {
        return "unknown".into();
    }
    // Banners that differ from the version the trackers list: Debian's 10.0p1 package
    // announces 10.0p2 (package-versioning.patch), Ubuntu 14.04's 6.6p1 announces 6.6.1p1.
    let upstream = match version {
        "10.0p2" => "10.0p1",
        "6.6.1p1" => "6.6p1",
        v => v,
    };
    let series = release_series(revision);
    let fixed = fixes.split(';').any(|entry| {
        let mut parts = entry.split_whitespace();
        let (Some(fam), Some(version), Some(first)) = (parts.next(), parts.next(), parts.next())
        else {
            return false;
        };
        if fam != family {
            return false;
        }
        // Ubuntu releases share upstream versions: a noble package is not fixed by a jammy one.
        let other = release_series(first);
        if series.is_some() && other.is_some() && other != series {
            return false;
        }
        if version == upstream {
            return first == "*" || dpkg_cmp(revision, first) != Ordering::Less;
        }
        // A release that moved to a newer upstream version after the fix carries it too.
        series.is_some() && other == series && version_numbers(version) < version_numbers(upstream)
    });
    if fixed { "fixed" } else { "unfixed" }.into()
}

/// The distribution release a package revision names: `deb12`, `ubuntu0.22.04`.
fn release_series(revision: &str) -> Option<&str> {
    static SERIES: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"deb[0-9]+|ubuntu0\.[0-9]{2}\.[0-9]{2}").expect("valid regex")
    });
    SERIES.find(revision).map(|m| m.as_str())
}

/// Orders two package revisions as `dpkg --compare-versions` does: `~` sorts before
/// everything, even the end (`1~jammy` < `1`), letters before other characters, and runs
/// of digits compare as numbers (`3ubuntu0.9` < `3ubuntu0.10`).
fn dpkg_cmp(a: &str, b: &str) -> Ordering {
    // Rank of a byte in a non-digit run; a digit ends the run like the end of the string.
    let rank = |c: Option<&u8>| match c {
        Some(b'~') => -1,
        Some(c) if c.is_ascii_alphabetic() => i32::from(*c),
        Some(c) if !c.is_ascii_digit() => i32::from(*c) + 256,
        _ => 0,
    };
    let text = |c: Option<&u8>| c.is_some_and(|c| !c.is_ascii_digit());
    let digits = |s: &[u8]| s.iter().take_while(|c| c.is_ascii_digit()).count();
    let (mut a, mut b) = (a.as_bytes(), b.as_bytes());
    while !a.is_empty() || !b.is_empty() {
        while text(a.first()) || text(b.first()) {
            match rank(a.first()).cmp(&rank(b.first())) {
                Ordering::Equal => (a, b) = (&a[1..], &b[1..]),
                other => return other,
            }
        }
        let (x, rest_a) = a.split_at(digits(a));
        let (y, rest_b) = b.split_at(digits(b));
        let zeros = |s: &[u8]| s.iter().take_while(|c| **c == b'0').count();
        let (x, y) = (&x[zeros(x)..], &y[zeros(y)..]);
        match x.len().cmp(&y.len()).then_with(|| x.cmp(y)) {
            Ordering::Equal => (a, b) = (rest_a, rest_b),
            other => return other,
        }
    }
    Ordering::Equal
}

/// The numbers of an upstream version, in order: `9.18.28` → `[9, 18, 28]`.
fn version_numbers(version: &str) -> Vec<u64> {
    version
        .split(|c: char| !c.is_ascii_digit())
        .filter_map(|n| n.parse().ok())
        .collect()
}

/// `wp_hide_core_version(page)`: WordPress appends its own version as `?ver=` to an asset
/// enqueued without one, so a plugin or theme asset carrying the core version says nothing
/// about the plugin. Returns the page with that parameter renamed to `wpcore=1` on every
/// plugin and theme asset; the core version is read from the generator meta and from core
/// assets. Nothing else of the page changes.
fn wp_hide_core_version(page: &str) -> String {
    static CORE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)(?:<meta[^>]+content=["']WordPress |wp-includes\\?/(?:css\\?/|blocks\\?/|js\\?/(?:wp-emoji-release|wp-embed|comment-reply))[^"'<> ]*\?ver=)([0-9]{1,2}(?:\.[0-9]{1,3}){1,2})"#,
        )
        .expect("valid regex")
    });
    static ASSET: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"(/(?:plugins|themes)/[^"'<> ]*?[?&;])ver=([0-9][0-9A-Za-z.\-]*)"#)
            .expect("valid regex")
    });
    let core: Vec<&str> = CORE
        .captures_iter(page)
        .filter_map(|c| c.get(1).map(|m| m.as_str()))
        .collect();
    if core.is_empty() {
        return page.to_string();
    }
    ASSET
        .replace_all(page, |c: &regex::Captures| {
            if core.contains(&&c[2]) {
                format!("{}wpcore=1", &c[1])
            } else {
                c[0].to_string()
            }
        })
        .into_owned()
}

/// Register all phase-1 string/regex/byte builtins onto `engine`.
pub fn register(engine: &mut Engine) {
    engine.register_fn("distro_backport", distro_backport);
    engine.register_fn("wp_hide_core_version", wp_hide_core_version);
    // regex family — with and without the optional icase flag (default false)
    engine.register_fn("eregmatch", |p: &str, s: &str| eregmatch(p, s, false));
    engine.register_fn("eregmatch", |p: &str, s: &str, ic: bool| {
        eregmatch(p, s, ic)
    });
    engine.register_fn("egrep", |p: &str, s: &str| egrep(p, s, false));
    engine.register_fn("egrep", |p: &str, s: &str, ic: bool| egrep(p, s, ic));
    engine.register_fn("ereg", |p: &str, s: &str| ereg(p, s, false));
    engine.register_fn("ereg", |p: &str, s: &str, ic: bool| ereg(p, s, ic));
    engine.register_fn("ereg_replace", |p: &str, r: &str, s: &str| {
        ereg_replace(p, r, s, false)
    });
    engine.register_fn("ereg_replace", |p: &str, r: &str, s: &str, ic: bool| {
        ereg_replace(p, r, s, ic)
    });

    // substrings / indexing
    engine.register_fn("substr", |s: &str, start: i64| substr_to_end(s, start));
    engine.register_fn("substr", |s: &str, start: i64, end: i64| {
        substr_range(s, start, end)
    });
    engine.register_fn("strstr", strstr);
    engine.register_fn("stridx", stridx);

    // case / trimming / length
    engine.register_fn("strlen", |s: &str| s.len() as i64);
    engine.register_fn("tolower", |s: &str| s.to_lowercase());
    engine.register_fn("toupper", |s: &str| s.to_uppercase());
    engine.register_fn("chomp", chomp);
    engine.register_fn("str_replace", |s: &str, find: &str, rep: &str| {
        s.replace(find, rep)
    });

    // bytes / numbers
    engine.register_fn("hexstr", hexstr);
    engine.register_fn("hex", |n: i64| format!("0x{n:x}"));
    engine.register_fn("ord", ord);
    engine.register_fn("crap", crap_n);
    engine.register_fn("crap", crap_data);
    engine.register_fn("int", |s: &str| s.trim().parse::<i64>().unwrap_or(0));
    engine.register_fn("int", |f: f64| f as i64);

    // split(s, sep) -> array of strings
    engine.register_fn("split", |s: &str, sep: &str| -> Array {
        if sep.is_empty() {
            return Array::new();
        }
        s.split(sep).map(|p| Dynamic::from(p.to_string())).collect()
    });

    // Query building — for loops over discovered parameters (`loop: over_expr:`).
    engine.register_fn("url_encode", |v: Dynamic| url_encode(&param_text(&v)));
    engine.register_fn("with_param", with_param);
}

#[cfg(test)]
mod tests {
    use super::*;
    use rhai::{Dynamic, Engine};

    fn eng() -> Engine {
        let mut e = Engine::new();
        register(&mut e);
        e
    }

    fn eval<T: Clone + Send + Sync + 'static>(code: &str) -> T {
        eng().eval::<T>(code).expect("eval ok")
    }

    #[test]
    fn url_encode_keeps_unreserved_only() {
        let s: String = eval(r#"url_encode("a-Z_0.~ ;id&x=1/é")"#);
        assert_eq!(s, "a-Z_0.~%20%3Bid%26x%3D1%2F%C3%A9");
    }

    #[test]
    fn with_param_replaces_and_sorts() {
        let s: String = eval(r#"with_param(#{ q: "hello", page: 2, empty: () }, "q", "';x")"#);
        assert_eq!(s, "empty=&page=2&q=%27%3Bx");
    }

    #[test]
    fn non_string_values_and_arrays() {
        let s: String = eval(r#"url_encode(42)"#);
        assert_eq!(s, "42");
        let s: String = eval(r#"with_param(#{ tags: ["a b", "c"] }, "page", 5)"#);
        assert_eq!(s, "page=5&tags=a%20b&tags=c");
    }

    #[test]
    fn with_param_adds_missing_name() {
        let s: String = eval(r#"with_param(#{}, "id", "1 2")"#);
        assert_eq!(s, "id=1%202");
    }

    #[test]
    fn eregmatch_returns_groups() {
        let arr: Array = eval(r#"eregmatch("uid=(\\d+)", "x uid=0(root)")"#);
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0].clone().into_string().unwrap(), "uid=0");
        assert_eq!(arr[1].clone().into_string().unwrap(), "0");
    }

    #[test]
    fn eregmatch_no_match_is_empty() {
        let arr: Array = eval(r#"eregmatch("ZZZ", "abc")"#);
        assert!(arr.is_empty());
    }

    #[test]
    fn ereg_icase() {
        assert!(!eval::<bool>(r#"ereg("ROOT", "root")"#));
        assert!(eval::<bool>(r#"ereg("ROOT", "root", true)"#));
    }

    #[test]
    fn egrep_filters_lines() {
        let out: String = eval(r#"egrep("gid", "uid=0\ngid=0\nfoo")"#);
        assert_eq!(out, "gid=0");
    }

    #[test]
    fn regex_cache_keeps_case_flags_apart_and_stays_bounded() {
        assert!(compile("abc", false).is_some_and(|re| !re.is_match("ABC")));
        assert!(compile("abc", true).is_some_and(|re| re.is_match("ABC")));
        let first = compile("abc", false).unwrap();
        assert!(Rc::ptr_eq(&first, &compile("abc", false).unwrap()));
        for i in 0..REGEX_CACHE_SIZE * 2 {
            assert!(compile(&format!("p{i}"), false).is_some());
        }
        assert!(REGEX_CACHE.with_borrow(|c| c.len()) <= REGEX_CACHE_SIZE);
    }

    #[test]
    fn ereg_replace_works() {
        let out: String = eval(r#"ereg_replace("\\d+", "N", "a1b22c")"#);
        assert_eq!(out, "aNbNc");
    }

    #[test]
    fn substr_inclusive_end_and_to_end() {
        assert_eq!(eval::<String>(r#"substr("abcdef", 2)"#), "cdef");
        assert_eq!(eval::<String>(r#"substr("abcdef", 1, 3)"#), "bcd");
        assert_eq!(eval::<String>(r#"substr("abc", 5)"#), "");
    }

    #[test]
    fn substr_takes_the_byte_offset_stridx_returns() {
        // Non-ASCII text before the cut: `stridx` counts bytes, so `substr` must too (#10404).
        let script = r#"let b = "é“⭐ é“⭐\n== Changelog ==\n= 3.0.9 =\n";
            substr(b, stridx(tolower(b), "changelog"))"#;
        assert_eq!(eval::<String>(script), "Changelog ==\n= 3.0.9 =\n");
    }

    #[test]
    fn string_helpers() {
        assert_eq!(eval::<i64>(r#"strlen("abc")"#), 3);
        assert_eq!(eval::<String>(r#"tolower("AbC")"#), "abc");
        assert_eq!(eval::<String>(r#"toupper("AbC")"#), "ABC");
        assert_eq!(eval::<String>("chomp(\"hi\\r\\n\")"), "hi");
        assert_eq!(eval::<String>(r#"str_replace("a.b.c", ".", "-")"#), "a-b-c");
        assert_eq!(eval::<String>(r#"strstr("key=value", "=")"#), "=value");
        assert_eq!(eval::<i64>(r#"stridx("key=value", "=")"#), 3);
        assert_eq!(eval::<i64>(r#"stridx("key", "=")"#), -1);
    }

    #[test]
    fn bytes_and_numbers() {
        assert_eq!(eval::<String>(r#"hexstr("AB")"#), "4142");
        assert_eq!(eval::<String>("hex(255)"), "0xff");
        assert_eq!(eval::<i64>(r#"ord("A")"#), 65);
        assert_eq!(eval::<String>("crap(3)"), "XXX");
        assert_eq!(eval::<String>(r#"crap(5, "ab")"#), "ababa");
        assert_eq!(eval::<i64>(r#"int("42")"#), 42);
    }

    #[test]
    fn split_returns_array() {
        let arr: Array = eval(r#"split("a:b:c", ":")"#);
        let got: Vec<String> = arr
            .into_iter()
            .map(|d: Dynamic| d.into_string().unwrap())
            .collect();
        assert_eq!(got, vec!["a", "b", "c"]);
    }

    #[test]
    fn dpkg_cmp_orders_like_dpkg() {
        let ascending = [
            "1~~",
            "1~",
            "1~bpo11+1",
            "1~jammy",
            "1",
            "1sarge1",
            "1+deb12u1~deb11u1",
            "1+deb12u1",
            "1+deb12u9",
            "1+deb12u10",
            "1.1",
            "2",
            "10",
        ];
        for pair in ascending.windows(2) {
            assert_eq!(dpkg_cmp(pair[0], pair[1]), Ordering::Less, "{pair:?}");
            assert_eq!(dpkg_cmp(pair[1], pair[0]), Ordering::Greater, "{pair:?}");
        }
        assert_eq!(dpkg_cmp("0ubuntu0.04", "0ubuntu0.4"), Ordering::Equal);
    }

    #[test]
    fn wp_hide_core_version_only_renames_plugin_and_theme_assets() {
        let page = r#"<meta name="generator" content="WordPress 6.4.2" />
<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>
<script src="/wp-content/plugins/a/a.js?ver=6.4.2"></script>
<link href="/wp-content/themes/t/style.css?x=1&#038;ver=6.4.2" />
<script src="/wp-content/plugins/a/b.js?ver=6.4.21"></script>
<script src="/wp-content/plugins/a/c.js?ver=8.1"></script>
Version: 6.4.2"#;
        let out = wp_hide_core_version(page);
        assert!(out.contains("plugins/a/a.js?wpcore=1\""));
        assert!(out.contains("style.css?x=1&#038;wpcore=1\""));
        assert!(out.contains("b.js?ver=6.4.21"));
        assert!(out.contains("c.js?ver=8.1"));
        assert!(out.contains("Version: 6.4.2"));

        // A core asset is enough when the generator meta is removed.
        let page = r#"<script src="/wp-includes/js/wp-emoji-release.min.js?ver=7.0"></script>
<script src="/wp-content/plugins/a/a.js?ver=7.0"></script>"#;
        assert!(wp_hide_core_version(page).contains("a.js?wpcore=1"));

        // Core stylesheets and block styles carry the core version too; a suffixed version is not it.
        for core in ["css/dashicons.min.css", "blocks/navigation/style.min.css"] {
            let page = format!(
                r#"<link href="/wp-includes/{core}?ver=7.0" /><script src="/wp-content/plugins/a/a.js?ver=7.0"></script><script src="/wp-content/plugins/a/b.js?ver=7.0-beta"></script>"#
            );
            let out = wp_hide_core_version(&page);
            assert!(out.contains("a.js?wpcore=1"), "{core}");
            assert!(out.contains("b.js?ver=7.0-beta"), "{core}");
        }

        // No sign of the core version: the page is left as it is.
        let page = r#"<script src="/wp-content/plugins/a/a.js?ver=6.4.2"></script>"#;
        assert_eq!(wp_hide_core_version(page), page);
    }

    #[test]
    fn distro_backport_reads_the_php_revision() {
        let fixes = "deb 7.0.33 0+deb9u6; ubuntu 7.2.24 0ubuntu0.18.04.1";
        let status = |b: &str| distro_backport(b, fixes);
        assert_eq!(status("PHP/7.0.33-0+deb9u6"), "fixed");
        assert_eq!(status("PHP/7.0.33-0+deb9u5"), "unfixed");
        assert_eq!(status("PHP/7.2.24-0ubuntu0.18.04.17 nginx"), "fixed");
        assert_eq!(status("PHP/7.2.10-0ubuntu0.18.04.1"), "unfixed");
        assert_eq!(status("PHP/7.0.33 Apache/2.4.25 (Debian)"), "unknown");
        assert_eq!(status("PHP/5.4.16 Apache/2.4.6 (CentOS)"), "unknown");
        assert_eq!(status("PHP/7.0.33 nginx/1.14.0"), "upstream");
        let sury = "PHP/7.0.33-1+ubuntu18.04.1+deb.sury.org+1";
        assert_eq!(status(sury), "upstream");
        let old_sury = "PHP/7.0.33-1+0~20181208203126.8+stretch~1.gbp5f2ed5";
        assert_eq!(status(old_sury), "upstream");
        assert_eq!(status("PHP/7.0.33 Apache/2.4 (Linux/openSUSE)"), "unknown");
    }

    #[test]
    fn distro_backport_reads_the_mysql_revision() {
        let fixes = "deb 5.0.51a 24+lenny5; deb 5.0.32 7etch3; ubuntu 5.0.22 0ubuntu6.06.15";
        let status = |b: &str| distro_backport(&format!("MySQL/{b}"), fixes);
        assert_eq!(status("5.0.51a-24+lenny5"), "fixed");
        assert_eq!(status("5.0.51a-24+lenny4-log"), "unfixed");
        assert_eq!(status("5.0.32-Debian_7etch3-log"), "fixed");
        assert_eq!(status("5.0.22-Debian_0ubuntu6.06.15-log"), "fixed");
        assert_eq!(status("5.0.22-Debian_0ubuntu6.06.3"), "unfixed");
        assert_eq!(status("5.7.42-log"), "upstream");
        let first = "deb 10.5.11 1; ubuntu 5.5.52 0ubuntu0.14.04.1";
        let tilde = |b: &str| distro_backport(&format!("MySQL/{b}"), first);
        assert_eq!(tilde("10.5.11-MariaDB-1~jammy"), "upstream");
        assert_eq!(tilde("10.5.11-MariaDB-1~bpo11+1"), "unfixed");
        assert_eq!(tilde("10.5.11-MariaDB-1"), "fixed");
        assert_eq!(tilde("10.5.10-MariaDB-1"), "unfixed");
        let woody = "deb 4.0.24 10sarge2";
        let banner = "MySQL/4.0.24_Debian-10sarge2-log";
        assert_eq!(distro_backport(banner, woody), "fixed");
        assert_eq!(status("10.5.11-MariaDB-1:10.5.11+maria~focal"), "upstream");
        assert_eq!(status("5.0.51a"), "upstream");
    }

    #[test]
    fn distro_backport_compares_the_package_revision() {
        let fixes = "deb 9.2p1 2+deb12u10; ubuntu 8.9p1 3ubuntu0.10; deb 8.4p1 *";
        let status = |b: &str| distro_backport(&format!("SSH-2.0-OpenSSH_{b}"), fixes);
        assert_eq!(status("9.2p1 Debian-2+deb12u10"), "fixed");
        assert_eq!(status("9.2p1 Debian-2+deb12u11\r\n"), "fixed");
        assert_eq!(status("9.2p1 Debian-2+deb12u9"), "unfixed");
        assert_eq!(status("9.2p1 Debian-2"), "unfixed");
        assert_eq!(status("9.2p1 Raspbian-2+deb12u10"), "fixed");
        assert_eq!(status("8.9p1 Ubuntu-3ubuntu0.9"), "unfixed");
        assert_eq!(status("8.9p1 Ubuntu-3ubuntu0.15"), "fixed");
        assert_eq!(status("8.4p1 Debian-5"), "fixed");
        let trixie = "deb 10.0p1 7+deb13u3";
        let banner = "SSH-2.0-OpenSSH_10.0p2 Debian-7+deb13u4";
        assert_eq!(distro_backport(banner, trixie), "fixed");
        assert_eq!(status("9.2p1 Debian-2+deb12u10~bpo11+1"), "unfixed");
        assert_eq!(status("9.2p1 Debian-2+deb12u11~deb11u1"), "fixed");
        let trusty = "ubuntu 6.6p1 2ubuntu2.8";
        let banner = "SSH-2.0-OpenSSH_6.6.1p1 Ubuntu-2ubuntu2.13";
        assert_eq!(distro_backport(banner, trusty), "fixed");
        // Same numbers, other family or other upstream version: not the fixed package.
        assert_eq!(status("9.2p1 Ubuntu-2ubuntu13"), "unfixed");
        assert_eq!(status("9.6p1 Debian-9"), "unfixed");
        assert_eq!(status("9.2p1 Debian"), "unknown");
        assert_eq!(status("9.7 FreeBSD-20240806"), "unknown");
        assert_eq!(status("9.2p1"), "upstream");
        assert_eq!(status("9.2"), "upstream");
        let other = |b: &str| distro_backport(b, "");
        assert_eq!(other("220 mx ESMTP Exim 4.95 Ubuntu Tue, 01"), "unknown");
        assert_eq!(other("220 debian.lan ESMTP Exim 4.96 Tue, 01"), "upstream");
        assert_eq!(other("220 ProFTPD 1.3.5 Server (Debian) [::1]"), "unknown");
        assert_eq!(other("220 ProFTPD 1.3.5 Server (ftp) [::1]"), "upstream");
        assert_eq!(other("Apache/2.4.6 (CentOS) PHP/5.4.16"), "unknown");
        assert_eq!(other("Samba 4.17.12-Debian"), "unknown");
        assert_eq!(other("Samba 4.15.13-Ubuntu"), "unknown");
        let suse = "Samba 4.7.11-git.153.b36ceaf.lp151.2.3.1-SUSE-oS15.1-x86_64";
        assert_eq!(other(suse), "unknown");
        assert_eq!(other("Samba 4.7.12-SerNet-RedHat-8.el7"), "unknown");
        assert_eq!(other("Samba 4.17.12"), "upstream");
        assert_eq!(other("Apache/2.4.6 (Red Hat Enterprise Linux)"), "unknown");
        assert_eq!(other("Apache/2.4.51 (Linux/SUSE)"), "unknown");
        assert_eq!(other("Apache/2.4.57 (Fedora Linux)"), "unknown");
        assert_eq!(other("Apache/1.3.9 (Unix) Debian/GNU"), "unknown");
        assert_eq!(
            other("Apache/1.3.22 (Unix)  (Red-Hat/Linux) mod_ssl/2.8.5"),
            "unknown"
        );
        assert_eq!(other("Apache/1.3.12 (Unix)  (SuSE/Linux)"), "unknown");
        assert_eq!(other("Apache-AdvancedExtranetServer/1.3.26"), "unknown");
        assert_eq!(other("Apache/2.2.15 (Scientific Linux)"), "unknown");
        assert_eq!(other("ProFTPD 1.3.5 Server (openSUSE)"), "unknown");
        assert_eq!(other("Apache/2.4.6 (Win64)\r\nX-Note: Debian"), "upstream");
        let bind = "deb 9.18.16 1~deb12u1; ubuntu 9.11.3 1ubuntu1.19+esm1";
        let check = |b: &str| distro_backport(b, bind);
        assert_eq!(check("9.18.16-1~deb12u1-Debian"), "fixed");
        assert_eq!(check("9.18.16-1_deb12u2-Debian"), "fixed");
        // `~` sorts first: the unsuffixed `1` is newer than its `1~deb12u1` rebuild.
        assert_eq!(check("9.18.16-1-Debian"), "fixed");
        assert_eq!(check("9.18.16-1~bpo11+1-Debian"), "unfixed");
        assert_eq!(check("9.18.16-1~deb11u1-Debian"), "unfixed");
        assert_eq!(check("9.11.3-1ubuntu1.18-Ubuntu"), "unfixed");
        assert_eq!(check("9.11.3-1ubuntu1.19+esm2-Ubuntu"), "fixed");
        let moved = "ubuntu 9.18.28 0ubuntu0.22.04.1; deb 9.18.28 1~deb12u2";
        let later = |b: &str| distro_backport(b, moved);
        assert_eq!(later("9.18.30-0ubuntu0.22.04.2-Ubuntu"), "fixed");
        assert_eq!(later("9.18.30-0ubuntu0.24.04.2-Ubuntu"), "unfixed");
        assert_eq!(later("9.18.24-1~deb12u1-Debian"), "unfixed");
        assert_eq!(later("9.18.33-1~deb12u2-Debian"), "fixed");
        let shared = "ubuntu 9.18.39 0ubuntu0.22.04.3; ubuntu 9.18.39 0ubuntu0.24.04.3";
        let release = |b: &str| distro_backport(b, shared);
        assert_eq!(release("9.18.39-0ubuntu0.24.04.2-Ubuntu"), "unfixed");
        assert_eq!(release("9.18.39-0ubuntu0.24.04.3-Ubuntu"), "fixed");
        assert_eq!(release("9.18.39-0ubuntu0.22.04.3-Ubuntu"), "fixed");
        assert_eq!(check("9.16.48-Debian"), "unknown");
        assert_eq!(check("9.10.3-P4-Ubuntu"), "unknown");
        assert_eq!(check("9.16.23-RH"), "unknown");
        assert_eq!(check("9.11.4-P2-RedHat-9.11.4-26.P2.el7_9.16"), "unknown");
        assert_eq!(check("9.18.16"), "upstream");
        assert_eq!(check("9.11.4-P2"), "upstream");
        assert_eq!(other("Apache/2.4.6 (Unix)"), "upstream");
    }
}
