#!/usr/bin/env python3
"""Gnat-TGP <= 1.2.20 mock — includes/tgpinc.php DOCUMENT_ROOT file inclusion (CVE-2010-1272).

The product source is no longer downloadable; the advisory (exploit-db 11621)
gives includes/tgpinc.php?DOCUMENT_ROOT=<url>. Under register_globals the
script includes a file under $DOCUMENT_ROOT, i.e. it behaves like

    include($DOCUMENT_ROOT . "/includes/config.php");

(the exact suffix is not known; the feed does not depend on it).

GT_MODE:
  vuln        PHP >= 5.2, allow_url_include = On, display_errors = On: a data:
              URL runs its PHP code, an http:// URL is fetched and included,
              other values give the include() warnings.
  nourl       PHP >= 5.2 defaults (allow_url_include = Off): URL wrappers are
              refused with a warning quoting the value; nothing runs or is fetched.
  php4        PHP 4.3: no data: wrapper, http:// fetched (allow_url_fopen),
              warnings name the function "main(".
  php4silent  php4 with display_errors = Off: only the OOB fetch shows it.
  patched     fixed copy: DOCUMENT_ROOT from the request is ignored (the
              server's own path is used), nothing attacker-chosen is included.
  reflect     another application echoing the raw parameter, even inside a
              fake "include(...)" text, on every page; never includes it.
GT_DIR: install folder (default /gnat-tgp).
"""
import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GT_MODE", "patched")
GT_DIR = os.environ.get("GT_DIR", "/gnat-tgp").rstrip("/")
SCRIPT_PATH = GT_DIR + "/includes/tgpinc.php"
SCRIPT = "/var/www" + SCRIPT_PATH
SUFFIX = "/includes/config.php"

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
        return text[: m.start()] + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest(), True
    return text, False


def include(root):
    """Body produced by include($DOCUMENT_ROOT."/includes/config.php"); (text, exited)."""
    target = root + SUFFIX
    low = target.lower()
    php4 = MODE.startswith("php4")
    display = MODE != "php4silent"
    if low.startswith("data:"):
        if MODE == "vuln":
            return run_included(target.split(",", 1)[1] if "," in target else "")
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
            "URL file-access is disabled in the server configuration in <b>%s</b> on line <b>3</b><br />\n"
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
        root = q.get("DOCUMENT_ROOT", [""])[0]

        if MODE == "reflect":
            self._send(200, "<html><body>Unknown page %s<br>include(%s) skipped</body></html>"
                       % (html.escape(self.path), html.escape(root)))
            return

        if parsed.path == GT_DIR + "/gnat/admin/index.php":
            self._send(200, "<html><head><title>Gnat-TGP Admin</title></head>"
                       "<body>Gnat-TGP;%s</body></html>" % ("1.2.21" if MODE == "patched" else "1.2.20"))
            return

        if parsed.path != SCRIPT_PATH:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return

        if MODE == "patched" or root == "":
            # Server's own document root: the real config is included, no output.
            self._send(200, "")
            return

        text, _ = include(root)
        self._send(200, text)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
