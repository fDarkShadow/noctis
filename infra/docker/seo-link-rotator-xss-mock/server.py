#!/usr/bin/env python3
"""WordPress Seo Link Rotator pusher.php title XSS mock.

SLR_MODE:
  vuln     <SLR_DIR>/wp-content/plugins/seolinkrotator/pusher.php?action=buildLink writes the decoded title unencoded
  patched  title is HTML-encoded
  echo     every .php path in the plugin directory writes it unencoded (control must suppress)
  nomarker like vuln but the output lacks the link box marker
SLR_DIR: WordPress directory (default: web root)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("SLR_MODE", "patched")
BASE = os.environ.get("SLR_DIR", "").rstrip("/")
PLUGIN = BASE + "/wp-content/plugins/seolinkrotator/"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        title = q.get("title", [""])[0]
        if MODE == "patched":
            title = html.escape(title)
        built = u.path == PLUGIN + "pusher.php" and q.get("action") == ["buildLink"]
        if built or (MODE == "echo" and u.path.startswith(PLUGIN) and u.path.endswith(".php")):
            box = "" if MODE == "nomarker" else "<div id=\"seoLinkHTMLBox\">"
            self._send(200, "%s<a href=\"http://example.test/\" title=\"%s\">link</a></div>" % (box, title))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
