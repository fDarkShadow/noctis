#!/usr/bin/env python3
"""WordPress AdRotate click tracker mock — CVE-2014-1854.

Emulates wp-content/plugins/adrotate/library/clicktracker.php. The real file
base64-decodes `track`, does list($ad, $group, $block, $remote) =
explode(",", $meta, 4) and, when $remote == 1, runs
    SELECT `link` FROM `wp_adrotate` WHERE `id` = $ad;
then wp_redirect()s (302) to the value; an empty value means no redirect
(wp_redirect returns false) and an empty 200.

The query runs on a real SQLite database (in memory) so a UNION SELECT is
really evaluated; version() is registered to mimic MySQL.

ADROTATE_MODE:
  vuln          3.9.4 — $ad concatenated unquoted into the query
  patched       3.9.5 — the block only runs when ad/group/block/remote are all
                numeric (is_numeric), otherwise an empty 200
  redirect_all  not the plugin: every request is 302-redirected to a dated
                URL full of digits (/2014/03/hello/?p=123) — a source check that
                only looks for a digit in Location reports it; this feed must not
"""
import base64
import os
import re
import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("ADROTATE_MODE", "patched")

TRACKER_PATHS = {
    "/wp-content/plugins/adrotate/library/clicktracker.php",
    "/wordpress/wp-content/plugins/adrotate/library/clicktracker.php",
}

NUMERIC_RE = re.compile(r"^\s*[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?$")


def db():
    con = sqlite3.connect(":memory:")
    con.create_function("version", 0, lambda: "5.5.40-0+wheezy1")
    con.execute("CREATE TABLE wp_adrotate (id INTEGER PRIMARY KEY, link TEXT)")
    con.execute("INSERT INTO wp_adrotate VALUES (1, 'http://advertiser.example/landing')")
    return con


def wp_sanitize_redirect(loc):
    # WordPress keeps only these characters in a redirect target
    return re.sub(r"[^a-zA-Z0-9\-~+_.?#=&;,/:%!*\[\]()@]", "", loc)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body=b"", ct="text/html; charset=UTF-8", location=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if location is not None:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _track(self, qs):
        track = qs.get("track", [""])[0]
        try:
            meta = base64.b64decode(track + "=" * (-len(track) % 4)).decode("latin-1")
        except Exception:
            meta = ""
        parts = meta.split(",", 3)
        parts += [None] * (4 - len(parts))
        ad, group, block, remote = parts
        if MODE == "patched":
            if not all(p is not None and NUMERIC_RE.match(p) for p in parts):
                return self._send(200)
        if remote is None or not NUMERIC_RE.match(remote) or float(remote) != 1:
            return self._send(200)
        try:
            row = db().execute(f"SELECT link FROM wp_adrotate WHERE id = {ad};").fetchone()
        except sqlite3.Error:
            row = None  # wpdb hides the error by default, get_var returns null
        link = "" if row is None or row[0] is None else str(row[0])
        link = wp_sanitize_redirect(link)
        if not link:
            return self._send(200)
        return self._send(302, location=link)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "redirect_all":
            return self._send(302, location="/2014/03/hello-world/?p=123")
        if url.path in TRACKER_PATHS:
            return self._track(parse_qs(url.query))
        if url.path in ("/", "/wordpress/"):
            return self._send(200, "<html><head><meta name=\"generator\" content=\"WordPress 3.8.1\" /></head><body>Blog</body></html>")
        return self._send(404, "<html><body>Page not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
