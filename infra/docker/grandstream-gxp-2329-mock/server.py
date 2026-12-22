#!/usr/bin/env python3
"""Grandstream GXP1600 api.values.get mock (CVE-2026-2329): reply shape from the public Rapid7 analysis.

GXP2329_MODE: vuln (firmware 1.0.7.79), patched (1.0.7.81), other (another model on old firmware)
"""
import os
import json
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GXP2329_MODE", "patched")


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
        req = parse_qs(self._body()).get("request", [""])[0]
        if self.path != "/cgi-bin/api.values.get" or req != "68:phone_model":
            self._send(404, "Not found")
            return
        fw = "1.0.7.81" if MODE == "patched" else "1.0.7.79"
        model = "GXP2170" if MODE == "other" else "GXP1630"
        self._send(200, json.dumps({"response": "success", "body": {"68": fw, "phone_model": model}}), "application/json")

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
