#!/usr/bin/env python3
"""Kaltura Community Edition install page mock (CVE-2016-15044).

Serves /start/index.php with the title and "Community Edition <version>" line
the product prints. Only the version / edition differ between modes; nothing
here implements the kdata deserialization (the feed is a version check).

Env:
  KALTURA_MODE     vuln (11.1.0-2) | patched (11.7.0-2)
  KALTURA_VERSION  override the version string
  KALTURA_EDITION  community (default) | onprem
  KALTURA_PREFIX   "" (default) | /Kaltura | /kvd — install location
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("KALTURA_MODE", "patched") == "vuln"
VERSION = os.environ.get("KALTURA_VERSION") or ("11.1.0-2" if VULN_MODE else "11.7.0-2")
EDITION = os.environ.get("KALTURA_EDITION", "community")
PREFIX = os.environ.get("KALTURA_PREFIX", "")

# The page also prints bundled-component versions (PHP/Apache) that must not be read as Kaltura's.
if EDITION == "onprem":
    LINE = f"<h1>Kaltura OnPrem {VERSION}</h1>"
else:
    LINE = f"<h1>Kaltura Community Edition {VERSION}</h1>"

PAGE = f"""<html><head><title>Kaltura Video Platform</title></head>
<body>
{LINE}
<p>Bundled PHP 5.3.3, Apache 2.2.15</p>
</body></html>
"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == PREFIX + "/start/index.php":
            self._send(200, PAGE)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
