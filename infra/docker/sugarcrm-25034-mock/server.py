#!/usr/bin/env python3
"""SugarCRM mock — legacy REST get_server_info version disclosure (CVE-2025-25034).

SUGAR_VERSION  version reported by get_server_info (default 6.5.20).
SUGAR_DIR      install folder (default /sugarcrm; "" = web root).
SUGAR_MODE     sugar (default): real-shaped reply, flavor + build_number;
               generic: another application answering {"version": ...} only;
               catchall: HTTP 200 JSON on every path, no SugarCRM keys;
               noinfo: SugarCRM that hides get_server_info (invalid_login error).
"""
import json
import os
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VERSION = os.environ.get("SUGAR_VERSION", "6.5.20")
DIR = os.environ.get("SUGAR_DIR", "/sugarcrm").rstrip("/")
MODE = os.environ.get("SUGAR_MODE", "sugar")
ENDPOINTS = {DIR + p for p in ("/service/v4_1/rest.php", "/service/v4/rest.php", "/service/v2/rest.php")}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if MODE == "catchall":
            return self._send(200, json.dumps({"status": "ok", "path": u.path}))
        if u.path not in ENDPOINTS:
            return self._send(404, "Not found", "text/plain")
        if q.get("method", [""])[0] != "get_server_info":
            return self._send(200, json.dumps({"name": "Invalid Login", "number": 10, "description": "Login attempt failed"}))
        if MODE == "generic":
            return self._send(200, json.dumps({"version": VERSION}))
        if MODE == "noinfo":
            return self._send(200, json.dumps({"name": "Invalid Session ID", "number": 11}))
        self._send(200, json.dumps({
            "flavor": "ent", "version": VERSION, "build_number": "1234",
            "build_timestamp": "2016-01-12 10:00pm", "gmt_time": "2026-12-11 13:00:00"}))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
