#!/usr/bin/env python3
"""Serendipity mock — comment.php?type=trackback url SQL injection (CVE-2012-2762).

Environment:
  S9Y_MODE   vuln | patched (url escaped, as in 1.6.2)
  S9Y_DIR    install path ("" = web root, "/serendipity" ...)
  S9Y_PAGE   default | decoy
               decoy: a page that always answers "trackback failed"
Emulates add_trackback(): the url is pasted into
  ... co.url='$url' <newline> GROUP BY co.id ORDER BY ...
over an empty comments table; exactly one row => "already have it" => failure,
otherwise the trackback is saved => success. A UNION SELECT of the wrong
column count is an SQL error (no rows => success).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("S9Y_MODE", "patched")
DIR = os.environ.get("S9Y_DIR", "/serendipity").rstrip("/")
PAGE = os.environ.get("S9Y_PAGE", "default")

FAIL = ('<?xml version="1.0" encoding="iso-8859-1"?>\n<response>\n    <error>1</error>\n'
        '    <message>Danger Will Robinson, trackback failed.</message>\n</response>')
OK = '<?xml version="1.0" encoding="iso-8859-1"?>\n<response>\n    <error>0</error>\n</response>'

UNION = re.compile(r"^[^']*'\s*UNION\s+SELECT\s+([\d,\s]+?)\s+FROM\s+\(SELECT\s+1\s+AS\s+id\)\s+AS\s+co\s+WHERE\s+'(\d)'\s*=\s*'(\d)$", re.I)


def rows(url):
    if MODE != "vuln":
        return 0  # escaped: no stored trackback has this url
    m = UNION.match(url)
    if not m:
        return 0
    cols = [c for c in re.split(r"\s*,\s*", m.group(1)) if c]
    if len(cols) != 18:
        return 0  # column count mismatch = SQL error
    return 1 if m.group(2) == m.group(3) else 0


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != DIR + "/comment.php":
            return self._send(404, "Not found", "text/plain")
        q = parse_qs(u.query, keep_blank_values=True)
        if q.get("type", [""])[0] != "trackback":
            return self._send(200, "<html><body>comment.php</body></html>", "text/html")
        if PAGE == "decoy":
            return self._send(200, FAIL)
        url = q.get("url", [""])[0]
        if not url:
            return self._send(200, FAIL)
        self._send(200, FAIL if rows(url) == 1 else OK)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
