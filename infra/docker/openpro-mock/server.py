#!/usr/bin/env python3
"""OpenPro 1.3.1 mock — LIBPATH file inclusion (CVE-2008-7087).

Real code (register_globals):

    lib/db.php      include_once($LIBPATH."/adodb/adodb.inc.php");   (line 6)
                    ...
                    $dbConnection = &ADONewConnection($dbType);      (line 34)

    search_wA.php   include_once("./config.php");    # sets $LIBPATH=$HOMEPATH."/lib"
                    include_once($LIBPATH."/db.php");
                    session_start(); ... require_login();   -> redirect to login.php

lib/db.php is reachable directly and does not load config.php, so the request
value is what gets included. search_wA.php only includes it when config.php is
missing (OP_MODE noconfig).

OP_MODE:
  vuln        PHP >= 5.2, register_globals = On, allow_url_include = On,
              display_errors = On: a data: URL runs its PHP code, an http://
              URL is fetched and included, other values give include warnings.
  noconfig    vuln, but config.php is missing: search_wA.php is a sink too,
              lib/db.php is not served (moved away) — 404.
  nourl       PHP >= 5.2 defaults (allow_url_include = Off): URL wrappers are
              refused with a warning quoting the value; nothing runs or is fetched.
  php4        PHP 4.3: no data: wrapper, http:// fetched (allow_url_fopen),
              warnings name the function "main(".
  php4silent  php4 with display_errors = Off: only the OOB fetch shows it.
  patched     register_globals = Off (the only fix): LIBPATH from the query is
              ignored, lib/db.php warns about "/adodb/adodb.inc.php" and dies.
  reflect     another application echoing the raw parameter (and a fake
              include_once( text) on every page.
OP_DIR: install folder (default /openpro).
"""
import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OP_MODE", "patched")
OP_DIR = os.environ.get("OP_DIR", "/openpro").rstrip("/")
ROOT = "/var/www" + OP_DIR

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")

LOGIN_PAGE = (
    "<html><head><title>OpenPro - Login</title></head><body>\n"
    "<form method=\"post\" action=\"login.php\">Username <input name=\"username\">"
    " Password <input type=\"password\" name=\"pwd\"></form>\n"
    "<a href=\"http://openpro.sourceforge.net\">http://openpro.sourceforge.net</a>\n"
    "</body></html>"
)


def warn(script, line, target, reason, display=True, php4=False):
    if not display:
        return ""
    esc = html.escape(target, quote=False)
    if php4:
        return (
            "<br />\n<b>Warning</b>:  main(%s): failed to open stream: %s in <b>%s</b> on line <b>%d</b><br />\n"
            "<br />\n<b>Warning</b>:  main(): Failed opening '%s' for inclusion "
            "(include_path='.:/usr/share/pear') in <b>%s</b> on line <b>%d</b><br />\n"
            % (esc, reason, script, line, esc, script, line)
        )
    fn = "include_once"
    return (
        "<br />\n<b>Warning</b>:  %s(%s) [<a href='function.%s'>function.%s</a>]: failed to open stream: %s in <b>%s</b> on line <b>%d</b><br />\n"
        "<br />\n<b>Warning</b>:  %s() [<a href='function.include'>function.include</a>]: Failed opening '%s' for inclusion "
        "(include_path='.:/usr/share/php') in <b>%s</b> on line <b>%d</b><br />\n"
        % (fn, esc, fn, fn, reason, script, line, fn, esc, script, line)
    )


def fatal(script, line, display=True):
    if not display:
        return ""
    return ("<br />\n<b>Fatal error</b>:  Call to undefined function ADONewConnection() in <b>%s</b> on line <b>%d</b><br />\n"
            % (script, line))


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
        return text[: m.start()] + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest(), True
    return text, False


def include(script, line, target):
    """Body produced by include_once(target); (text, exited)."""
    low = target.lower()
    php4 = MODE.startswith("php4")
    display = MODE != "php4silent"
    if low.startswith("data:"):
        if MODE in ("vuln", "noconfig"):
            payload = target.split(",", 1)[1] if "," in target else ""
            return run_included(payload)
        if MODE == "nourl":
            return (
                "<br />\n<b>Warning</b>:  include_once() [<a href='function.include-once'>function.include-once</a>]: "
                "data:// wrapper is disabled in the server configuration by allow_url_include=0 in <b>%s</b> on line <b>%d</b><br />\n"
                % (script, line) + warn(script, line, target, "no suitable wrapper could be found"), False)
        return warn(script, line, target, "No such file or directory", display, php4), False
    if low.startswith(("http://", "https://", "ftp://")):
        if MODE in ("vuln", "noconfig", "php4", "php4silent"):
            body = fetch(target)
            if body is None:
                return warn(script, line, target, "HTTP request failed!", display, php4), False
            return run_included(body)
        return (
            "<br />\n<b>Warning</b>:  include_once() [<a href='function.include-once'>function.include-once</a>]: "
            "URL file-access is disabled in the server configuration in <b>%s</b> on line <b>%d</b><br />\n"
            % (script, line) + warn(script, line, target, "no suitable wrapper could be found"), False)
    return warn(script, line, target, "No such file or directory", display, php4), False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        lib = q.get("LIBPATH", [None])[0]
        display = MODE != "php4silent"

        if MODE == "reflect":
            self._send(200, "<html><body>Unknown page %s<br>include_once(%s) skipped</body></html>"
                       % (html.escape(self.path), html.escape(lib or "")))
            return

        path = parsed.path
        if path in (OP_DIR + "/login.php", OP_DIR + "/"):
            self._send(200, LOGIN_PAGE)
            return
        if path == OP_DIR + "/version":
            self._send(200, "1.3.1", ct="text/plain")
            return

        if path == OP_DIR + "/lib/db.php" and MODE != "noconfig":
            script = ROOT + "/lib/db.php"
            # register_globals Off: $LIBPATH is unset -> "" . "/adodb/adodb.inc.php"
            value = lib if (lib is not None and MODE != "patched") else ""
            text, exited = include(script, 6, value + "/adodb/adodb.inc.php")
            if exited:
                self._send(200, text)
                return
            self._send(200, text + fatal(script, 34, display))
            return

        if path == OP_DIR + "/search_wA.php":
            script = ROOT + "/search_wA.php"
            if MODE == "noconfig":
                out = warn(script, 2, "./config.php", "No such file or directory")
                text, exited = include(script, 3, (lib or "") + "/db.php")
                out += text
                if exited:
                    self._send(200, out)
                    return
                self._send(200, out + fatal(ROOT + "/lib/db.php", 34, display))
                return
            # config.php overwrote $LIBPATH: the real lib/db.php is included,
            # then require_login() redirects anonymous users.
            self._send(302, "", headers={"Location": "http://localhost%s/login.php" % OP_DIR,
                                         "Set-Cookie": "PHPSESSID=4f1c2a9e0b7d3e5f6a8c9d0e1f2a3b4c; path=/"})
            return

        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
