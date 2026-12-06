#!/usr/bin/env python3
"""WordPress BackWPup 1.6.1 mock — wp_xml_export.php wpabs include (CVE-2011-4342).

app/wp_xml_export.php uses the "wpabs" parameter as a path prefix of a file it
includes. With register_globals = On, allow_url_include = On and
magic_quotes_gpc = Off, a data: URL runs its PHP code.

BACKWPUP_MODE:
  vuln      wpabs is included: a data: URL's PHP snippet runs.
  patched   fixed plugin: wpabs is ignored.
  reflect   page echoing its raw query string (never runs anything).
BACKWPUP_DIR: WordPress folder (default /wordpress).
"""
import base64
import hashlib
import html
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("BACKWPUP_MODE", "patched")
WP_DIR = os.environ.get("BACKWPUP_DIR", "/wordpress").rstrip("/")
SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\s*\?>")


def run_include(wpabs):
    """What PHP prints for include($wpabs . 'wp-load.php')."""
    if not wpabs.lower().startswith("data:"):
        return "<br />\n<b>Warning</b>: include(%swp-load.php): failed to open stream\n" % html.escape(wpabs)
    head, _, payload = wpabs[5:].partition(",")
    if head.lower().endswith(";base64"):
        try:
            text = base64.b64decode(payload, validate=True).decode("latin-1")
        except Exception:
            return ""  # a base64 URL followed by the appended "wp-load.php" is invalid
    else:
        text = urllib.parse.unquote(payload)
    m = SNIPPET.search(text)
    if m:
        return text[: m.start()] + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest()
    return text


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
        if MODE == "reflect":
            self._send(200, "<html><body>Not found: %s</body></html>" % html.escape(self.path))
            return
        if parsed.path != WP_DIR + "/wp-content/plugins/backwpup/app/wp_xml_export.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "vuln":
            self._send(200, run_include(q.get("wpabs", [""])[0]))
        else:
            self._send(200, "")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
