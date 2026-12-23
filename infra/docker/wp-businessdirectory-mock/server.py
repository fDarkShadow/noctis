#!/usr/bin/env python3
"""WP-BusinessDirectory upload.remove mock (CVE-2026-6070): vuln = 4.0.x without a
session check (echoes the joined path), patched = 4.0.2 "Unauthorized", other = a
WordPress without the plugin (home page).
CVE-2026-89273: the review like task runs the injected SLEEP in vuln mode and casts reviewId when patched.
WPBD_LIKE=blocked: the task is refused (version branch). WPBD_LIKE=slow: every answer is slow (not a proof)."""
import os
import re
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("WPBD_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def do_POST(self):
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode())
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        like = os.environ.get("WPBD_LIKE")
        if MODE == "other" or like == "blocked" or q.get("task") != ["companies.increaseReviewLikeCountAjax"]:
            return self._send(403 if like == "blocked" else 200, "text/html", "<html><title>Blog</title></html>")
        value = form.get("reviewId", [""])[0]
        sleep = re.search(r"SLEEP\((\d)\)", value)
        if like == "slow":
            time.sleep(7)
        elif MODE == "vuln" and sleep:
            time.sleep(int(sleep.group(1)))
        if MODE != "vuln":
            value = "-1"
        self._send(200, "text/xml", '<?xml version="1.0" encoding="utf-8" ?><company_statement><answer result="1" reviewId="%s"/></company_statement></xml>' % value)

    def _send(self, code, ct, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path.startswith("/wp-content/plugins/wp-businessdirectory/readme.txt") and MODE != "other":
            tag = "4.0.2" if MODE == "vuln" else "4.0.3"
            return self._send(200, "text/plain", "=== WP-BusinessDirectory - Business directory plugin for Wordpress ===\nStable tag: %s\n" % tag)
        q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
        body, ct = "<html><head><title>Blog</title></head><body></body></html>", "text/html"
        if MODE != "other" and q.get("directory") and q.get("task") == ["upload.remove"]:
            ct = "text/xml"
            if MODE == "vuln":
                p = "/var/www/html/wp-content/uploads/wp-businessdirectory/pictures/" + q["_filename"][0]
                attrs = 'filename="%s" info="" name="%s" error=""' % (p, p)
            else:
                attrs = 'filename="" info="Unauthorized" name="" error="403"'
            body = '<?xml version="1.0" encoding="utf-8" ?><remove><picture %s pos="" /></remove></xml>' % attrs
        data = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
