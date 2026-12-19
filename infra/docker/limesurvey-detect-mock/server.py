#!/usr/bin/env python3
"""LimeSurvey detection mock (no CVE).

LSD_MODE
  vuln     /limesurvey/index.php carries the generator meta tag; docs/release_notes.txt lists the version
  ctx      /survey/index.php carries the survey-identification prompt (older release), no release notes
  patched  nothing served (404)
  echo     every path returns the generator page (the absent-page control must suppress it)
  partial  /limesurvey/index.php: 200 page without any marker (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("LSD_MODE", "patched")
FRONT = ('<html><head><meta name="generator" content="LimeSurvey http://www.limesurvey.org" />'
         "<title>LimeSurvey</title></head><body>Welcome</body></html>")
OLD = "<html><body>You have not provided a survey identification number</body></html>"
NOTES = "Changes from 2.06lts build 160310 to 2.50+ build 160426\n- fixed issue\n\nChanges from 2.05 to 2.06\n- upgrade to 5\n"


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
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, FRONT)
        if MODE == "vuln" and path == "/limesurvey/index.php":
            return self._send(200, FRONT)
        if MODE == "vuln" and path == "/limesurvey/docs/release_notes.txt":
            return self._send(200, NOTES)
        if MODE == "ctx" and path == "/survey/index.php":
            return self._send(200, OLD)
        if MODE == "partial" and path == "/limesurvey/index.php":
            return self._send(200, "<html><head><title>Welcome</title></head></html>")
        self._send(404, "Not found")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
