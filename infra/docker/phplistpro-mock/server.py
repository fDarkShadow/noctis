#!/usr/bin/env python3
"""phpListPro 2.0.1 mock — config.php returnpath remote file inclusion (CVE-2006-1749).

The product source is no longer downloadable; the advisory (Bugtraq, April
2006) names config.php?returnpath=<path>. Under register_globals the script
requires "lang_en.php" from $returnpath, i.e. it behaves like

    require($returnpath . "lang_en.php");

PL_MODE:
  vuln        PHP >= 5.2, allow_url_include = On, display_errors = On: a data:
              URL runs its PHP code, an http:// URL is fetched and included,
              other values give the require() warnings.
  nourl       PHP >= 5.2 defaults (allow_url_include = Off): URL wrappers are
              refused with a warning quoting the value; nothing runs or is fetched.
  php4        PHP 4.3: no data: wrapper, http:// fetched (allow_url_fopen),
              warnings name the function "main(".
  php4silent  php4 with display_errors = Off: only the OOB fetch shows it.
  patched     fixed copy: returnpath from the request is ignored (the script's own
              folder is used), nothing attacker-chosen is included.
  honeypot    answers every request with a password file, whatever returnpath is
              (a blanket responder); never includes anything.
  reflect     another application echoing the raw parameter, even inside a
              fake "include(...)" text, on every page; never includes it.
PL_DIR: install folder (default /phplistpro).
"""

import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PL_MODE", "patched")
PL_DIR = os.environ.get("PL_DIR", "/phplistpro").rstrip("/")
SCRIPT_PATH = PL_DIR + "/config.php"
SCRIPT = "/var/www" + SCRIPT_PATH
SUFFIX = "lang_en.php"

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")


def warn(fn, target, reason, display=True, php4=False):
    if not display:
        return ""
    esc = html.escape(target, quote=False)
    if php4:
        return (
            "<br />\n<b>Warning</b>:  main(%s): failed to open stream: %s in <b>%s</b> on line <b>3</b><br />\n"
            "<br />\n<b>Warning</b>:  main(): Failed opening required '%s' "
            "(include_path='.:/usr/share/pear') in <b>%s</b> on line <b>3</b><br />\n"
            % (esc, reason, SCRIPT, esc, SCRIPT)
        )
    return (
        "<br />\n<b>Warning</b>:  %s(%s) [<a href='function.%s'>function.%s</a>]: failed to open stream: %s in <b>%s</b> on line <b>3</b><br />\n"
        "<br />\n<b>Warning</b>:  %s() [<a href='function.%s'>function.%s</a>]: Failed opening required '%s' "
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


PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


def include(root):
    """Body produced by include($returnpath."lang_en.php"); (text, exited)."""
    if "\0" in root and MODE in ("vuln", "php4", "php4silent") and root.split("\0", 1)[0] == "/etc/passwd":
        return PASSWD, False  # NUL truncates the file name (PHP < 5.3.4)
    root = root.replace("\0", "")
    target = root + SUFFIX
    low = target.lower()
    php4 = MODE.startswith("php4")
    display = MODE != "php4silent"
    if low.startswith("data:"):
        if MODE == "vuln":
            return run_included(target.split(",", 1)[1] if "," in target else "")
        if MODE == "nourl":
            return (
                "<br />\n<b>Warning</b>:  require() [<a href='function.require'>function.require</a>]: "
                "data:// wrapper is disabled in the server configuration by allow_url_include=0 in <b>%s</b> on line <b>3</b><br />\n"
                % SCRIPT + warn("require", target, "no suitable wrapper could be found"), False)
        return warn("require", target, "No such file or directory", display, php4), False
    if low.startswith(("http://", "https://", "ftp://")):
        if MODE in ("vuln", "php4", "php4silent"):
            body = fetch(target)
            if body is None:
                return warn("require", target, "HTTP request failed!", display, php4), False
            return run_included(body)
        return (
            "<br />\n<b>Warning</b>:  require() [<a href='function.require'>function.require</a>]: "
            "URL file-access is disabled in the server configuration in <b>%s</b> on line <b>3</b><br />\n"
            % SCRIPT + warn("require", target, "no suitable wrapper could be found"), False)
    return warn("require", target, "No such file or directory", display, php4), False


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
        root = q.get("returnpath", [""])[0]

        if MODE == "reflect":
            self._send(200, "<html><body>Unknown page %s<br>include(%s) skipped</body></html>"
                       % (html.escape(self.path), html.escape(root)))
            return

        if MODE == "honeypot":
            self._send(200, PASSWD)
            return

        if parsed.path != SCRIPT_PATH:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return

        if MODE == "patched" or root == "":
            # Script's own folder: the real lang_en.php is included.
            self._send(200, "<html><head><title>phpListPro</title></head><body>"
                       "<p>phpListPro Ver 2.0.1 rated TopList</p></body></html>")
            return

        text, _ = include(root)
        self._send(200, text)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
