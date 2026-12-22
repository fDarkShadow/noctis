#!/usr/bin/env python3
"""Crawl4AI Docker API mock (CVE-2026-26217).

CRAWL4AI_MODE:
  vuln      /html reads file:// URLs (0.7.8 reply shapes)
  patched   file:// refused with 400 (0.8.0)
  catchall  every /html request answers the passwd page (the absent-file control must suppress the finding)
"""
import os
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CRAWL4AI_MODE", "patched")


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
        return self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")

    def do_POST(self):
        try:
            url = json.loads(self._body()).get("url", "")
        except ValueError:
            url = ""
        passwd = "<p>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin...</p>"
        if self.path != "/html":
            self._send(404, "{}", "application/json")
        elif MODE == "catchall" or (MODE == "vuln" and url == "file:///etc/passwd"):
            self._send(200, json.dumps({"html": passwd, "url": url, "success": True}, separators=(",", ":")), "application/json")
        elif MODE == "vuln":
            self._send(500, json.dumps({"detail": "500: Local file not found: " + url[7:]}), "application/json")
        else:
            self._send(400, '{"detail":"URL must start with http://, https://, raw:, raw://"}', "application/json")

    def do_GET(self):
        self._send(404, "{}", "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
