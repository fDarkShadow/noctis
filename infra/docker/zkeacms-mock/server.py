#!/usr/bin/env python3
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ZKEACMS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if not isinstance(body, str):
            body = json.dumps(body, ensure_ascii=False, separators=(",", ":"))
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_PUT(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        auth = self.headers.get("Authorization", "")
        if self.path != "/api/Article/Update":
            self._send(404, "Not found", "text/plain")
        elif MODE == "any_bearer" and auth.startswith("Bearer "):
            self._send(415, {"title": "Unsupported Media Type", "status": 415})
        elif MODE == "vuln_old" and auth == "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1bmlxdWVfbmFtZSI6ImFkbWluIiwibmJmIjoxNzAwMDAwMDAwLCJleHAiOjIxNDc0ODMwMDAsImlzcyI6IlpLRUFDTVMuU2VjdXJpdHkuVG9rZW5zLklzc3VlciIsImF1ZCI6IlpLRUFDTVMuU2VjdXJpdHkuVG9rZW5zLkF1ZGllbmNlIn0.Lk3P0mVvuaFGH8NhRFT2-Gv6HEQurElRmcXU5s4tRu0":
            self._send(415, {"title": "Unsupported Media Type", "status": 415})
        elif MODE == "vuln_norole" and auth == "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1bmlxdWVfbmFtZSI6ImFkbWluIiwibmJmIjoxNzAwMDAwMDAwLCJleHAiOjIxNDc0ODMwMDAsImlzcyI6IlpLRUFDTVMuU2VjdXJpdHkuVG9rZW5zLklzc3VlciIsImF1ZCI6IlpLRUFDTVMuU2VjdXJpdHkuVG9rZW5zLkF1ZGllbmNlIn0.EXRXA_Fh4vW9jWR10VXn4AJxMmQ1Ni4d-aMMDrhX-EY":
            self._send(403, "Forbidden", "text/plain")
        elif MODE == "vuln" and auth == "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1bmlxdWVfbmFtZSI6ImFkbWluIiwibmJmIjoxNzAwMDAwMDAwLCJleHAiOjIxNDc0ODMwMDAsImlzcyI6IlpLRUFDTVMuU2VjdXJpdHkuVG9rZW5zLklzc3VlciIsImF1ZCI6IlpLRUFDTVMuU2VjdXJpdHkuVG9rZW5zLkF1ZGllbmNlIn0.EXRXA_Fh4vW9jWR10VXn4AJxMmQ1Ni4d-aMMDrhX-EY":
            self._send(415, {"title": "Unsupported Media Type", "status": 415})
        else:
            self._send(401, "", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
