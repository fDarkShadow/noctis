#!/usr/bin/env python3
"""WordPress Google Doc Embedder Enhanced Viewer mock — CVE-2014-9173.

Emulates wp-content/plugins/google-document-embedder/view.php (2.5.14). The real
file needs embedded/mobile/chrome in the query (else wp_die "Invalid URL
format"), then runs
    SELECT * FROM wp_gde_profiles WHERE profile_id = $gpid      (unquoted)
and unserialize()s the 4th column (profile_data) of the first row. It then
fetches https://docs.google.com/viewer?<query string>; on a 200 it replaces
"gview/resources_gview/client/js" with "?jsfile=gview/resources_gview/client/js"
and "</head>" with '<link rel="stylesheet" type="text/css" href="<vw_css>">'
+ "</head>" when the profile has a vw_css; otherwise it prints its own error
page (<title>GDE Error: </title>).

The SQL is emulated strictly for the shapes a scanner sends (plain id, UNION
SELECT of 4 columns with CONCAT of 0x literals / integers / int*int, and the
derived-table SLEEP condition); anything else is a SQL error, which wpdb
hides (no row). unserialize() is strict: string lengths must match.

GDE_MODE:
  vuln          2.5.14, the Google fetch answers 200 (stylesheet link proof)
  vuln_offline  2.5.14, the server cannot fetch the Google page → error page
                (only the time-based proof works)
  patched       2.5.15+ — view.php was removed: 404
  tarpit        not vulnerable: gpid is cast to an integer, the error page is
                shown, and a WAF holds every request containing "SLEEP" for the
                same 9 s — a timing check without a gap test reports it
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("GDE_MODE", "patched")

VIEW = "/wp-content/plugins/google-document-embedder/view.php"
VIEW_PATHS = {VIEW, "/wordpress" + VIEW}

DEFAULT_PROFILE = (
    'a:4:{s:8:"tb_flags";s:0:"";s:8:"vw_flags";s:0:"";'
    's:10:"vw_bgcolor";s:7:"#EBEBEB";s:6:"vw_css";s:0:"";}'
)
PROFILES = {1: DEFAULT_PROFILE}

GOOGLE_PAGE = (
    "<html><head><title>Google Docs - Viewer</title>"
    '<script src="gview/resources_gview/client/js/1234-viewer.js"></script>'
    "</head><body><div id=\"content-pane\" class=\"view\">Viewer</div></body></html>"
)

ERROR_PAGE = (
    "\n<html>\n<head>\n\t<title>GDE Error: </title>\n</head>\n<body>\n\t<p>GDE Error: "
    "Unable to retrieve document contents. Please try again or switch to Standard "
    "Viewer.</p>\n</body>\n</html>"
)

SLEEP_RE = re.compile(
    r"^\s*(\d+)\s+(?:AND|OR)\s+\(\s*SELECT\s+\*\s+FROM\s+\(\s*SELECT\s*\(\s*SLEEP\((\d+)\)\s*\)\s*\)\s*\w+\s*\)\s*$",
    re.I,
)
UNION_RE = re.compile(r"^\s*(-?\d+)\s+UNION\s+(?:ALL\s+)?SELECT\s+(.+?)\s*$", re.I | re.S)
INT_RE = re.compile(r"^\s*(-?\d+)\s*$")


class SqlError(Exception):
    pass


def split_top(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return [p.strip() for p in out]


def eval_expr(e):
    e = e.strip()
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", e)
    if m:
        if len(m.group(1)) % 2:
            raise SqlError("odd hex")
        return bytes.fromhex(m.group(1)).decode("latin-1")
    m = re.fullmatch(r"(-?\d+)\s*\*\s*(-?\d+)", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    m = re.fullmatch(r"-?\d+", e)
    if m:
        return e
    m = re.fullmatch(r"CONCAT\s*\((.*)\)", e, re.I | re.S)
    if m:
        return "".join(eval_expr(p) for p in split_top(m.group(1)))
    raise SqlError("unsupported expression: " + e)


def query_profile_data(gpid):
    """Return profile_data of the first row, or None (no row / SQL error)."""
    m = INT_RE.match(gpid)
    if m:
        return PROFILES.get(int(m.group(1)))
    m = SLEEP_RE.match(gpid)
    if m:
        time.sleep(int(m.group(2)))
        return None  # SLEEP() returns 0: the condition is false, no row
    m = UNION_RE.match(gpid)
    if m:
        cols = split_top(m.group(2))
        if len(cols) != 4:
            raise SqlError("column count")
        rows = []
        if int(m.group(1)) in PROFILES:
            rows.append(PROFILES[int(m.group(1))])
        rows.append(eval_expr(cols[3]))
        return rows[0]
    raise SqlError("syntax")


def php_unserialize_map(s):
    """Strict unserialize of a:N:{s:L:"k";s:L:"v";...} — None on any mismatch."""
    b = s.encode("latin-1")
    m = re.match(rb"a:(\d+):\{", b)
    if not m:
        return None
    n, pos, out = int(m.group(1)), m.end(), {}

    def read_str(p):
        mm = re.match(rb's:(\d+):"', b[p:])
        if not mm:
            return None, p
        ln = int(mm.group(1))
        start = p + mm.end()
        val = b[start:start + ln]
        if len(val) != ln or b[start + ln:start + ln + 2] != b'";':
            return None, p
        return val.decode("latin-1"), start + ln + 2

    for _ in range(n):
        k, pos = read_str(pos)
        if k is None:
            return None
        v, pos = read_str(pos)
        if v is None:
            return None
        out[k] = v
    if b[pos:pos + 1] != b"}":
        return None
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _view(self, url):
        qs = parse_qs(url.query, keep_blank_values=True)
        if not any(k in qs for k in ("embedded", "mobile", "chrome")):
            return self._send(500, "<html><body><p>Invalid URL format</p></body></html>")

        if MODE == "tarpit":
            if "sleep" in url.query.lower():
                time.sleep(9)
            return self._send(200, ERROR_PAGE)

        profile = None
        if "gpid" in qs:
            try:
                data = query_profile_data(qs["gpid"][0])
            except SqlError:
                data = None  # wpdb hides the error, get_results returns null
            if data is not None:
                profile = php_unserialize_map(data)

        if MODE == "vuln_offline":
            return self._send(200, ERROR_PAGE)

        code = GOOGLE_PAGE.replace(
            "gview/resources_gview/client/js", "?jsfile=gview/resources_gview/client/js")
        css = (profile or {}).get("vw_css", "")
        if css:
            code = code.replace(
                "</head>", '<link rel="stylesheet" type="text/css" href="' + css + "\">\n</head>")
        return self._send(200, code)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path in VIEW_PATHS and MODE != "patched":
            return self._view(url)
        if url.path in ("/", "/wordpress/"):
            return self._send(200, "<html><head><meta name=\"generator\" content=\"WordPress 4.0\" /></head><body>Blog</body></html>")
        return self._send(404, "<html><head><title>Page not found</title></head><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
