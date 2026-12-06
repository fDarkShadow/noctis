#!/usr/bin/env python3
"""PHP Traverser 0.8.0 mock — mp3_id.php BASE file inclusion (CVE-2009-4085).

Real code (assets/plugins/mp3_id/mp3_id.php, line 32, no guard before it):

    include_once $GLOBALS['BASE'].'/PEAR/PEAR.php';

then only define() calls and the MP3_Id class: a direct request prints
nothing else. With register_globals On, BASE=<x> (and GLOBALS[BASE]=<x> on
PHP < 4.4.1 / 5.0.5) sets $GLOBALS['BASE'].

TRAV_MODE:
  vuln        PHP 5.2, allow_url_include = On, magic_quotes_gpc = On,
              display_errors = On: a data: URL runs its PHP code, an http://
              URL is fetched and included, a NUL byte becomes "\\0" (no cut),
              other values give the include_once() warnings.
  nourl       PHP >= 5.3.4 defaults (allow_url_include = Off): URL wrappers
              refused, NUL paths rejected; only the warnings.
  php4        PHP 4.3, magic_quotes_gpc Off: no data: wrapper, http:// fetched,
              "../…/etc/passwd%00" includes the file, warnings name "main(".
  php4silent  php4 with display_errors = Off: only the file read and the OOB
              fetch show it.
  patched     register_globals Off: BASE is ignored, include_once of
              "/PEAR/PEAR.php" fails (warning without the value).
  reflect     another application echoing the raw parameter (and a fake
              include_once( text) on every page.
  honeypot    returns /etc/passwd and win.ini for any request.
TRAV_OS: linux (default) or windows (file read serves windows/win.ini).
TRAV_DIR: install folder (default /phptraverse).
"""
import hashlib
import html
import os
import posixpath
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("TRAV_MODE", "patched")
OS = os.environ.get("TRAV_OS", "linux")
TRAV_DIR = os.environ.get("TRAV_DIR", "/phptraverse").rstrip("/")
PAGE = TRAV_DIR + "/assets/plugins/mp3_id/mp3_id.php"
DOCROOT = "C:/xampp/htdocs" if OS == "windows" else "/var/www"
SCRIPT = DOCROOT + PAGE

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")


def warn(target, reason):
    if MODE == "php4silent":
        return ""
    esc = html.escape(target, quote=False)
    if MODE.startswith("php4"):
        return (
            "<br />\n<b>Warning</b>:  main(%s): failed to open stream: %s in <b>%s</b> on line <b>32</b><br />\n"
            "<br />\n<b>Warning</b>:  main(): Failed opening '%s' for inclusion "
            "(include_path='.:/usr/share/pear') in <b>%s</b> on line <b>32</b><br />\n"
            % (esc, reason, SCRIPT, esc, SCRIPT)
        )
    return (
        "<br />\n<b>Warning</b>:  include_once(%s) [<a href='function.include-once'>function.include-once</a>]: "
        "failed to open stream: %s in <b>%s</b> on line <b>32</b><br />\n"
        "<br />\n<b>Warning</b>:  include_once() [<a href='function.include'>function.include</a>]: "
        "Failed opening '%s' for inclusion (include_path='.:/usr/share/php') in <b>%s</b> on line <b>32</b><br />\n"
        % (esc, reason, SCRIPT, esc, SCRIPT)
    )


def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.read(4096).decode("latin-1", "replace")
    except Exception:
        return None


def run_included(text):
    m = SNIPPET.search(text)
    if m:
        return text[: m.start()] + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest()
    return text


def local_file(path):
    """Content of a local file the include resolves to, or None."""
    base = posixpath.dirname(SCRIPT)
    full = posixpath.normpath(posixpath.join(base, path)).lower()
    if OS == "windows":
        if full.endswith(("c:/windows/win.ini", "/windows/win.ini")) and "noctis-absent" not in full:
            return WININI
    elif full == "/etc/passwd":
        return PASSWD
    return None


def include(base):
    target = base + "/PEAR/PEAR.php"
    low = target.lower()
    if low.startswith("data:"):
        if MODE == "vuln":
            return run_included(target.split(",", 1)[1] if "," in target else "")
        if MODE == "nourl":
            return ("<br />\n<b>Warning</b>:  include_once(): data:// wrapper is disabled in the server "
                    "configuration by allow_url_include=0 in <b>%s</b> on line <b>32</b><br />\n" % SCRIPT
                    + warn(target, "no suitable wrapper could be found"))
        return warn(target, "No such file or directory")
    if low.startswith(("http://", "https://", "ftp://")):
        if MODE in ("vuln", "php4", "php4silent"):
            body = fetch(target)
            return warn(target, "HTTP request failed!") if body is None else run_included(body)
        return warn(target, "no suitable wrapper could be found")
    if "\x00" in target:
        if MODE.startswith("php4"):
            content = local_file(target.split("\x00", 1)[0])
            if content is not None:
                return content
            return warn(target.split("\x00", 1)[0], "No such file or directory")
        if MODE == "vuln":  # magic_quotes_gpc: NUL -> "\0", no cut
            return warn(target.replace("\x00", "\\0"), "No such file or directory")
        return ("<br />\n<b>Warning</b>:  include_once(): Filename cannot contain null bytes in "
                "<b>%s</b> on line <b>32</b><br />\n" % SCRIPT)
    return warn(target, "No such file or directory")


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

        if MODE == "honeypot":
            self._send(200, "<html><body><pre>" + PASSWD + WININI + "</pre></body></html>")
            return
        if MODE == "reflect":
            self._send(200, "<html><body>Unknown page %s<br>include_once(%s) skipped</body></html>"
                       % (html.escape(self.path), html.escape(q.get("BASE", [""])[0])))
            return
        if parsed.path != PAGE:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return

        if MODE == "patched":
            self._send(200, warn("/PEAR/PEAR.php", "No such file or directory"))
            return

        base = q.get("BASE", [None])[0]
        if base is None and MODE.startswith("php4"):  # GLOBALS[x] still honoured on PHP 4.3
            base = q.get("GLOBALS[BASE]", [None])[0]
        self._send(200, include(base or ""))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
