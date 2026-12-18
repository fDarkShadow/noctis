#!/usr/bin/env python3
"""Graylog detection mock (no CVE) — web interface (/) and REST API (/system/cluster/node, /api/).

GLD_MODE:
  vuln     web page with title + X-Graylog-Node-ID, and the REST API answers
  api_root only /api/ answers (no /system/cluster/node)
  patched  nothing Graylog-like (404)
  echo     every path answers 200 with the web page and the API JSON (control must suppress it)
  partial  / has the title but no X-Graylog-Node-ID; /system/cluster/node has no header
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("GLD_MODE", "patched")
WEB = "<html><head><title>Graylog Web Interface</title></head><body></body></html>"
NODE = '{"cluster_id":"a1b2c3","node_id":"n1","is_master":true,"version":"4.3.0"}'
API = '{"cluster_id":"a1b2c3","node_id":"n1","version":"4.3.0"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = urlsplit(self.path).path
        hdr = {"X-Graylog-Node-ID": "5ba4f1e2-aaaa-bbbb-cccc-0123456789ab"}
        ctype = "text/html"
        code, body = 404, "Not found"
        if MODE == "echo":
            code, body = 200, WEB + NODE
        elif MODE == "vuln" and path == "/":
            code, body = 200, WEB
        elif MODE == "vuln" and path == "/system/cluster/node":
            code, body, ctype = 200, NODE, "application/json"
        elif MODE in ("vuln", "api_root") and path == "/api/":
            code, body, ctype = 200, API, "application/json"
        elif MODE == "partial" and path == "/":
            code, body, hdr = 200, WEB, {}
        elif MODE == "partial" and path == "/system/cluster/node":
            code, body, hdr, ctype = 200, NODE, {}, "application/json"
        data = body.encode()
        self.send_response(code)
        if code == 200 and MODE != "partial" and (MODE != "api_root"):
            for k, v in hdr.items():
                self.send_header(k, v)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
