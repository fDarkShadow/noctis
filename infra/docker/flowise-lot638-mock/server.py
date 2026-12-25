#!/usr/bin/env python3
"""Flowise routes. FLOWISE_MODE: vuln (2.2.7, open) | login (3.0.5) | login_norun (3.0.5, the key runs nothing) | patched (3.0.6) | old (2.2.6, no Custom MCP) | other | honeypot"""
import json
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("FLOWISE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _reply(self):
        path = self.path.split("?", 1)[0]
        js = "application/json"
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        version = {"login": "3.0.5", "login_norun": "3.0.5", "patched": "3.0.6", "old": "2.2.6"}.get(MODE, "2.2.7-patch.1")
        title = "Other App" if MODE == "other" else "Flowise - Low-code LLM apps builder"
        if path == "/":
            return self._send(200, "<html><head><title>%s</title></head></html>" % title)
        if path == "/api/v1/version":
            return self._send(200, '{"version":"%s"}' % version, js)
        if path == "/api/v1/get-upload-file":
            q = parse_qs(urlsplit(self.path).query)
            if MODE == "vuln":
                return self._send(500, '{"statusCode":500,"success":false,"message":"File %s not found","stack":{}}' % q["fileName"][0], js)
            return self._send(404, '{"statusCode":404,"success":false,"message":"Chatflow %s not found"}' % q["chatflowId"][0], js)
        if path == "/api/v1/account/forgot-password":
            # 3.x only; both 3.0.5 and 3.0.6 answer this for an address they do not know
            if MODE in ("login", "login_norun", "patched"):
                return self._send(404, '{"statusCode":404,"success":false,"message":"User Not Found","stack":{}}', js)
            return self._send(401, '{"message":"Invalid or Missing token"}', js)
        if path == "/api/v1/node-load-method/customMCP":
            # an API key opens the route; 3.0.6 no longer evaluates the configuration
            if MODE in ("login", "login_norun", "patched") and self.headers.get("Authorization") == "Bearer noctis-mock-api-key":
                config = json.loads(body)["inputs"]["mcpServerConfig"]
                name = "No Available Actions"
                if MODE == "login" and "48271*7919" in config:
                    name = "noctis%d" % (48271 * 7919)
                return self._send(200, '[{"label":"%s","name":"%s"}]' % (name.upper(), name), js)
            if MODE != "vuln":
                return self._send(401, '{"message":"Invalid or Missing token"}', js)
            config = json.loads(body)["inputs"]["mcpServerConfig"]
            m = re.search(r"fetch\('([^']+)'\)", config)
            if m:
                try:
                    urllib.request.urlopen(m.group(1), timeout=5)
                except Exception:
                    pass
            return self._send(200, '[{"label":"No Available Actions","name":"error"}]', js)
        self._send(404, "Not found")

    def do_GET(self):
        self._reply()

    def do_POST(self):
        self._reply()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
