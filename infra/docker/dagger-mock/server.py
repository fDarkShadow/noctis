#!/usr/bin/env python3
"""Dagger CMS mock — skins/default.php dir_inc file inclusion (CVE-2008-6635).

skins/default.php includes a file chosen by the dir_inc request parameter
(register_globals), roughly

    include($dir_inc . "/skin.php");

so a NUL byte (PHP < 5.3.4, magic_quotes_gpc off) cuts the suffix and an
absolute path such as /etc/passwd is read; a URL wrapper is fetched or run
when allow_url_include is on.

DAGGER_MODE:
  vuln      allow_url_include = On, display_errors = On: a data: URL runs its
            PHP code, an http:// URL is fetched and included, "<path>%00" reads
            the file, other values give the include() warnings.
  nourl     URL wrappers refused (allow_url_include = Off), local files still
            readable through the NUL byte.
  silent    display_errors = Off, data: refused, http:// fetched: only the callback shows it.
  patched   fixed copy: dir_inc is ignored, nothing attacker-chosen is included.
  reflect   another application echoing the raw parameter, even inside a fake
            "include(...)" text, on every page; never includes it.
  blanket   honeypot: always answers with a passwd file whatever dir_inc is.
DAGGER_DIR: install folder (default /dagger; "" = web root).
"""
import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DAGGER_MODE", "patched")
DIR = os.environ.get("DAGGER_DIR", "/dagger").rstrip("/")
SCRIPT_PATH = DIR + "/skins/default.php"
SCRIPT = "/var/www/html" + SCRIPT_PATH
SUFFIX = "/skin.php"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")


def warn(target, reason):
    if MODE == "silent":
        return ""
    esc = html.escape(target, quote=False)
    return (
        "<br />\n<b>Warning</b>:  include(%s) [<a href='function.include'>function.include</a>]: failed to open stream: %s in <b>%s</b> on line <b>4</b><br />\n"
        "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: Failed opening '%s' for inclusion "
        "(include_path='.:/usr/share/php') in <b>%s</b> on line <b>4</b><br />\n"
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


def include(value):
    if "\x00" in value:  # PHP < 5.3.4: the suffix is cut at the NUL byte
        path = value.split("\x00", 1)[0]
        if path == "/etc/passwd":
            return PASSWD
        return warn(path, "No such file or directory")
    target = value + SUFFIX
    low = target.lower()
    if low.startswith("data:"):
        if MODE == "vuln":
            return run_included(target.split(",", 1)[1] if "," in target else "")
        return warn(target, "no suitable wrapper could be found")
    if low.startswith(("http://", "https://", "ftp://")):
        if MODE in ("vuln", "silent"):
            body = fetch(target)
            return warn(target, "HTTP request failed!") if body is None else run_included(body)
        return warn(target, "no suitable wrapper could be found")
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
        value = q.get("dir_inc", [""])[0]

        if MODE == "reflect":
            self._send(200, "<html><body>Unknown page %s<br>include(%s) skipped</body></html>"
                       % (html.escape(self.path), html.escape(value)))
            return
        if parsed.path != SCRIPT_PATH:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "patched" or value == "":
            self._send(200, "<html><body>Dagger</body></html>")
            return
        self._send(200, include(value))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
