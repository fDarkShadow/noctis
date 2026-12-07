#!/usr/bin/env python3
"""CrawlTrack mock — html/infoen.htm with the real headings
">CrawlTrack informations<" and ">CrawlTrack <version><".

Env:
  CRAWLTRACK_MODE     vuln (3.2.6) | patched (3.2.7)
  CRAWLTRACK_VERSION  overrides the version string
  CRAWLTRACK_DIR      install folder ("" = web root, default "/crawltrack")
  CRAWLTRACK_NOINFO   "1" = page without the "informations" heading (another app)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("CRAWLTRACK_MODE", "patched") == "vuln"
VERSION = os.environ.get("CRAWLTRACK_VERSION") or ("3.2.6" if VULN_MODE else "3.2.7")
DIR = os.environ.get("CRAWLTRACK_DIR", "/crawltrack").rstrip("/")
NOINFO = os.environ.get("CRAWLTRACK_NOINFO") == "1"

HEAD = "Release notes" if NOINFO else "CrawlTrack informations"

PAGE = f"""<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN">
<html>
<head><title>CrawlTrack</title></head>
<body>
<div class="content"><h1>{HEAD}</h1>
<h2>CrawlTrack {VERSION}</h2>
<p>CrawlTrack is a tool to track crawlers and visitors of a web site.</p>
</div>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == DIR + "/html/infoen.htm":
            self._send(200, PAGE)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
