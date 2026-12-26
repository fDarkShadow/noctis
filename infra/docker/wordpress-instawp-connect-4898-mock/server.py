#!/usr/bin/env python3
# WordPress with InstaWP Connect (CVE-2024-4898): config REST route and plugin readme.
# INSTAWP_MODE: vuln (0.1.0.38) or patched (0.1.0.39).
# INSTAWP_VARIANT: noroute = REST API blocked; plain = REST only through ?rest_route=;
# catchall = every POST answers like the vulnerable route; old = 0.0.9.20, whose route must not be called
# (it answers as open here, so a probe would show); noreadme = readme blocked.
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

class Base(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, content_type="text/html", headers=()):
        data = body.encode()
        self.send_response(code)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

MODE = os.environ.get("INSTAWP_MODE", "patched")
VARIANT = os.environ.get("INSTAWP_VARIANT", "")
VERSION = "0.0.9.20" if VARIANT == "old" else ("0.1.0.38" if MODE == "vuln" else "0.1.0.39")
OPEN = '{"status":false,"connect_id":0,"message":"Api key is required"}'
CLOSED = '{"status":false,"message":"This request is not authorized."}'

class Handler(Base):
    def do_GET(self):
        if urlsplit(self.path).path == "/wp-content/plugins/instawp-connect/readme.txt" and VARIANT != "noreadme":
            return self.reply(200, f"=== InstaWP Connect - 1-click WP Staging & Migration ===\nStable tag: {VERSION}\n", "text/plain")
        self.reply(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        url = urlsplit(self.path)
        if VARIANT == "catchall":
            return self.reply(200, OPEN, "application/json")
        pretty = url.path == "/wp-json/instawp-connect/v1/config" and VARIANT != "plain"
        plain = url.path == "/" and parse_qs(url.query).get("rest_route") == ["/instawp-connect/v1/config"]
        if VARIANT != "noroute" and (pretty or plain):
            return self.reply(200, OPEN if MODE == "vuln" else CLOSED, "application/json")
        self.reply(404, '{"code":"rest_no_route","message":"No route was found","data":{"status":404}}', "application/json")

if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
