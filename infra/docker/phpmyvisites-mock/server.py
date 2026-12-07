#!/usr/bin/env python3
"""phpMyVisites mock — CVE-2009-4763 (version fingerprint on index.php).

PHPMV_MODE:
  vuln     front page names phpMyVisites, version meta 2.3 (QoD 70).
  patched  same page, fixed release 2.4.
  decoy    no phpMyVisites name, same version meta (product gate; must stay clean).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PHPMV_MODE", "patched")
DIRS = ("/phpmv2", "/phpmyvisites", "")

PAGE = """<!DOCTYPE html>
<html><head>
<title>%s</title>
<meta name="version" content="%s" />
</head><body><a href="http://www.phpmyvisites.us/">%s</a></body></html>"""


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
        path = self.path.split("?")[0]
        if not any(path == d + "/index.php" for d in DIRS):
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, PAGE % ("phpMyVisites", "2.3", ">phpMyVisites"))
        if MODE == "patched":
            return self._send(200, PAGE % ("phpMyVisites", "2.4", ">phpMyVisites"))
        return self._send(200, PAGE % ("Some other stats", "2.3", "Some other stats"))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
