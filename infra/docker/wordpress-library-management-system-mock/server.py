#!/usr/bin/env python3
"""Library Management System plugin SQL injection mock (CVE-2026-12582).

LMS_MODE
  vuln      3.5.7, the injected sleep delays the reply
  noproof   3.5.7, no delay (version test only)
  patched   3.5.8
  other     another plugin's readme
  nopage    3.5.7, no public library page
  catchall  every path answers the same page

CVE-2025-12707 (bid of the public library page) uses its own modes: bid-vuln, bid-fixed (3.2.1, no delay),
bid-nopage (3.2.1, no library page: never reported).
"""
import os
import base64
import re
import time
from urllib.parse import urlsplit, parse_qs

NONCE = "a1b2c3d4e5"
BID = re.compile(r"^1\+\(SELECT 0 FROM \(SELECT SLEEP\((\d+)\)\)x\)$")
SLEEP = re.compile(r"^\(SELECT 0 FROM \(SELECT SLEEP\((\d+)\)\)x\)$")
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE.startswith("bid-"):
            self._bid(u)
        elif MODE == "catchall":
            self._send(200, "<html>Library Management System</html>")
        elif u.path == "/wp-content/plugins/library-management-system/README.txt":
            if MODE == "other":
                self._send(200, "=== Another Plugin ===\nStable tag: 3.5.7\n", "text/plain")
            else:
                self._send(200, "=== Library Management System ===\nStable tag: %s\n" % ("3.5.8" if MODE == "patched" else "3.5.7"), "text/plain")
        elif u.path == "/wp-library-books/" and MODE != "nopage":
            self._send(200, '<script>var owt7_library = {"ajaxurl":"/wp-admin/admin-ajax.php","ajax_nonce":"%s","page_no":"1"};</script>' % NONCE)
        else:
            self._send(404, "Not found")

    def _bid(self, u):
        query = parse_qs(u.query)
        page = u.path == "/wp-library-books/" or query.get("pagename") == ["wp-library-books"]
        if u.path == "/wp-content/plugins/library-management-system/README.txt":
            self._send(200, "=== Library Management System ===\nStable tag: 3.2.1\n", "text/plain")
        elif page and MODE in ("bid-vuln", "bid-fixed"):
            m = BID.match(base64.b64decode(query.get("bid", [""])[0]).decode("latin-1"))
            if m and MODE == "bid-vuln":
                time.sleep(int(m.group(1)))
            self._send(200, '<div class="owt7-lms"><h2>Book List</h2></div>')
        else:
            self._send(404, "Not found")

    def do_POST(self):
        u = urlsplit(self.path)
        form = parse_qs(self._body())
        get = lambda k: form.get(k, [""])[0]
        if u.path != "/wp-admin/admin-ajax.php" or get("action") != "owt7_front_handler" or get("owt7_lms_nonce") != NONCE:
            self._send(400, "0")
            return
        if MODE == "vuln":
            m = SLEEP.match(base64.b64decode(get("book_id")).decode("latin-1"))
            if m:
                time.sleep(int(m.group(1)))
        self._send(200, '[0,"No book found"]', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
