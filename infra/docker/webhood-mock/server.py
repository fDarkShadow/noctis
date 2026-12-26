#!/usr/bin/env python3
"""Webhood backend mock (PocketBase behind Kong), answers as the upstream v0.9.0 / v0.9.1 backend.

WEBHOOD_MODE=vuln        no database admin account (<= 0.9.0 default install)
WEBHOOD_MODE=patched     an admin account exists (0.9.1)
WEBHOOD_MODE=pocketbase  a plain PocketBase with no admin, not Webhood (no /api/beta routes)
WEBHOOD_MODE=catchall    answers every request with the same 400 validation body
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WEBHOOD_MODE", "patched")
FORM = (b'{"code":400,"message":"Something went wrong while processing your request.","data":{'
        b'"email":{"code":"validation_required","message":"Cannot be blank."},'
        b'"password":{"code":"validation_required","message":"Cannot be blank."}}}')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _missing(self):
        self._send(404, b'{"code":404,"message":"Not Found.","data":{}}')

    def do_GET(self):
        if MODE == "catchall":
            self._send(400, FORM)
        elif self.path == "/api/beta/scans" and MODE != "pocketbase":
            self._send(401, b'{"code":401,"message":"The request requires valid authorization token to be set.","data":{}}')
        else:
            self._missing()

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "catchall":
            self._send(400, FORM)
        elif self.path != "/api/admins":
            self._missing()
        elif MODE in ("vuln", "pocketbase"):
            self._send(400, FORM)
        else:
            self._send(401, b'{"code":401,"message":"The request requires valid admin authorization token to be set.","data":{}}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
