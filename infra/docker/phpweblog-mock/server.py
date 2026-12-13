#!/usr/bin/env python3
"""phpWebLog 0.5.3 mock — add-on index.php PATH file inclusion (CVE-2005-0698).

Real code (phpweblog-0.5.3 tarball, register_globals style, nothing checks PATH):

    backend/addons/links/index.php, line 27:  include_once($PATH . "/functions.php");
    backend/addons/polls/index.php, line 23:  include_once($PATH . "/polls.inc.php");

PWL_MODE:
  vuln     PHP >= 5.2, allow_url_include = On, display_errors = On: a data: URL runs its
           PHP code, an http:// URL is fetched and included, anything else gives the
           include_once() warnings quoting the value.
  nourl    PHP >= 5.2 defaults (allow_url_include = Off): URL wrappers are refused with
           messages quoting the value; nothing runs or is fetched.
  silent   allow_url_include = On, display_errors = Off: only the OOB fetch shows it.
  patched  register_globals Off: PATH is ignored, the include fails on "/functions.php" only.
  reflect  another application echoing the raw parameter (with a fake include_once( text)
           on every page: never "<value>/functions.php", never runs it).
PWL_DIR: install folder (default /phpweblog, "" for the web root).
"""
import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PWL_MODE", "patched")
PWL_DIR = os.environ.get("PWL_DIR", "/phpweblog").rstrip("/")
# script path -> (suffix appended to PATH, line of the include_once)
ADDONS = {
    "/backend/addons/links/index.php": ("/functions.php", 27),
    "/backend/addons/polls/index.php": ("/polls.inc.php", 23),
}
SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")
FRONT = "<html><head><title>phpWebLog</title></head><body>phpWebLog 0.5.3</body></html>"


def errors(script, line, target, reason):
    esc = html.escape(target, quote=False)
    return (
        "<br />\n<b>Warning</b>:  include_once(%s): failed to open stream: %s in <b>%s</b> on line <b>%d</b><br />\n"
        "<br />\n<b>Warning</b>:  include_once(): Failed opening '%s' for inclusion "
        "(include_path='.:/usr/share/php') in <b>%s</b> on line <b>%d</b><br />\n"
        % (esc, reason, script, line, esc, script, line)
    )


def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:  # allow_url_include
            return r.read(4096).decode("latin-1", "replace")
    except Exception:
        return None


def run_included(text, script, line):
    """What PHP prints when it includes `text` (only our probe snippet is run)."""
    m = SNIPPET.search(text)
    if m:
        return text[: m.start()] + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest()
    return text + "\n<br />\n<b>Fatal error</b>:  Call to undefined function F_drawMain() in <b>%s</b> on line <b>%d</b><br />\n" % (script, line + 6)


def include(path_value, suffix, script, line):
    target = path_value + suffix
    low = target.lower()
    display = MODE != "silent"
    if low.startswith("data:"):
        if MODE in ("vuln", "silent"):
            out = run_included(target.split(",", 1)[1] if "," in target else "", script, line)
            return out if display else ""
        if MODE == "nourl":
            return ("<br />\n<b>Warning</b>:  include_once(): data:// wrapper is disabled in the server "
                    "configuration by allow_url_include=0 in <b>%s</b> on line <b>%d</b><br />\n" % (script, line)
                    + errors(script, line, target, "no suitable wrapper could be found"))
    if low.startswith(("http://", "https://", "ftp://")):
        if MODE in ("vuln", "silent"):
            body = fetch(target)
            if body is None:
                return errors(script, line, target, "HTTP request failed!") if display else ""
            return run_included(body, script, line) if display else ""
        if MODE == "nourl":
            return ("<br />\n<b>Warning</b>:  include_once(): URL file-access is disabled in the server "
                    "configuration in <b>%s</b> on line <b>%d</b><br />\n" % (script, line)
                    + errors(script, line, target, "no suitable wrapper could be found"))
    return errors(script, line, target, "No such file or directory") if display else ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        value = q.get("PATH", [""])[0]

        if MODE == "reflect":
            self._send(200, "<html><body>Unknown page %s<br>include_once(%s) skipped</body></html>"
                       % (html.escape(self.path), html.escape(value)))
            return
        if parsed.path in (PWL_DIR + "/index.php", PWL_DIR + "/"):
            self._send(200, FRONT)
            return
        rel = parsed.path[len(PWL_DIR):] if parsed.path.startswith(PWL_DIR) else ""
        if rel not in ADDONS:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        suffix, line = ADDONS[rel]
        script = "/var/www" + PWL_DIR + rel
        if MODE == "patched":
            self._send(200, errors(script, line, suffix, "No such file or directory"))
            return
        self._send(200, include(value, suffix, script, line))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
