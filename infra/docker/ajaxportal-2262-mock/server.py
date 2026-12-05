#!/usr/bin/env python3
"""MyioSoft AjaxPortal 3.0 mock — install/di.php pathtoserverdata file inclusion (CVE-2009-2262).

Real code (install/di.php, register_globals, per the June 2009 advisory):

    include $pathtoserverdata."serverdata.php";

No separator: the value is a raw prefix of "serverdata.php".

AP_MODE:
  vuln        PHP >= 5.2, allow_url_include = On, display_errors = On: a data:
              URL runs its PHP code, an http:// URL is fetched and included,
              other values give the include() warnings.
  nourl       PHP >= 5.2 defaults (allow_url_include = Off): URL wrappers are
              refused with a warning quoting the value; nothing runs or is fetched.
  php4        PHP 4.3: no data: wrapper, http:// fetched (allow_url_fopen),
              warnings name the function "main(".
  php4silent  php4 with display_errors = Off: only the OOB fetch shows it.
  noglobals   register_globals Off: the parameter is ignored, the page
              includes the bare "serverdata.php" (warning names only that).
  patched     fixed installer: the parameter is ignored and nothing is
              included from it; the page answers normally.
  reflect     another application echoing the raw parameter (and a fake
              include( text) on every page: never "<value>serverdata.php".
AP_DIR: install folder (default /ajaxportal).
"""
import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("AP_MODE", "patched")
AP_DIR = os.environ.get("AP_DIR", "/ajaxportal").rstrip("/")
SCRIPT = "/var/www" + (AP_DIR or "") + "/install/di.php"

HEAD = "<html><head><title>MyioSoft EasyInstaller</title></head>\n<body>\n"
TAIL = "<h2>MyioSoft EasyInstaller</h2><p>Database settings saved.</p></body></html>"

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")


def warn(fn, target, reason, display=True, php4=False):
    if not display:
        return ""
    esc = html.escape(target, quote=False)
    if php4:
        return (
            "<br />\n<b>Warning</b>:  main(%s): failed to open stream: %s in <b>%s</b> on line <b>3</b><br />\n"
            "<br />\n<b>Warning</b>:  main(): Failed opening '%s' for inclusion "
            "(include_path='.:/usr/share/pear') in <b>%s</b> on line <b>3</b><br />\n"
            % (esc, reason, SCRIPT, esc, SCRIPT)
        )
    return (
        "<br />\n<b>Warning</b>:  %s(%s) [<a href='function.%s'>function.%s</a>]: failed to open stream: %s in <b>%s</b> on line <b>3</b><br />\n"
        "<br />\n<b>Warning</b>:  %s() [<a href='function.%s'>function.%s</a>]: Failed opening '%s' for inclusion "
        "(include_path='.:/usr/share/php') in <b>%s</b> on line <b>3</b><br />\n"
        % (fn, esc, fn, fn, reason, SCRIPT, fn, fn, fn, esc, SCRIPT)
    )


def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:  # allow_url_fopen / allow_url_include
            return r.read(4096).decode("latin-1", "replace")
    except Exception:
        return None


def run_included(text):
    """What PHP prints when it includes `text` (only our probe snippet is run)."""
    m = SNIPPET.search(text)
    if m:
        out = text[: m.start()]
        return out + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest(), True
    return text, False


def include(dd):
    """Body produced by `include $pathtoserverdata."serverdata.php"`; (text, exited)."""
    target = dd + "serverdata.php"
    low = target.lower()
    php4 = MODE.startswith("php4")
    display = MODE != "php4silent"
    if low.startswith("data:"):
        if MODE == "vuln":
            payload = target.split(",", 1)[1] if "," in target else ""
            return run_included(payload)
        if MODE == "nourl":
            return (
                "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
                "data:// wrapper is disabled in the server configuration by allow_url_include=0 in <b>%s</b> on line <b>3</b><br />\n"
                % SCRIPT + warn("include", target, "no suitable wrapper could be found"), False)
        return warn("include", target, "No such file or directory", display, php4), False
    if low.startswith(("http://", "https://", "ftp://")):
        if MODE in ("vuln", "php4", "php4silent"):
            body = fetch(target)
            if body is None:
                return warn("include", target, "HTTP request failed!", display, php4), False
            return run_included(body)
        return (
            "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
            "http:// wrapper is disabled in the server configuration by allow_url_include=0 in <b>%s</b> on line <b>3</b><br />\n"
            % SCRIPT + warn("include", target, "no suitable wrapper could be found"), False)
    return warn("include", target, "No such file or directory", display, php4), False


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
        pv = q.get("pathtoserverdata", [""])[0]

        if MODE == "reflect":
            # Echoes the raw value, even with a fake include( prefix: never
            # with "serverdata.php" appended, and never runs it.
            self._send(200, "<html><body>Unknown page %s<br>include(%s) skipped</body></html>"
                       % (html.escape(self.path), html.escape(pv)))
            return

        if parsed.path != AP_DIR + "/install/di.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return

        if MODE == "patched":
            self._send(200, HEAD + TAIL)
            return

        if MODE == "noglobals":
            # $pathtoserverdata undefined: include "serverdata.php" from the
            # include path (missing in this copy).
            self._send(200, HEAD + warn("include", "serverdata.php", "No such file or directory") + TAIL)
            return

        text, exited = include(pv)
        out = HEAD + text
        if exited:
            self._send(200, out)
            return
        self._send(200, out + TAIL)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
