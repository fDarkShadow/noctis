#!/usr/bin/env python3
"""RevPi Webstatus mock. REVPI_MODE: vuln | patched | nospace | other | catchall."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("REVPI_MODE", "patched")
VERSION = "2.4.6" if MODE == "patched" else "2.4.5"
LOGIN_PAGE = "<!DOCTYPE html><html><head><title>RevPi Login</title></head><body></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", cookie=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        if cookie:
            self.send_header("Set-Cookie", cookie)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            if MODE == "other":
                return self._send(200, "<html><head><title>Router Login</title></head></html>")
            return self._send(200, LOGIN_PAGE)
        if self.path == "/config.json":
            return self._send(200, '{\n\t"version": "%s",\n\t"c_year": "2023"\n}' % VERSION, "application/json")
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if self.path != "/php/dal.php":
            return self._send(404, "Not found")
        try:
            req = json.loads(raw)
        except ValueError:
            req = {}
        ok = {"status": "SUCCESS", "errType": "0", "message": "",
              "data": {"uuid": "0" * 32, "hostname": "RevPi1", "sessionId": "aaaa.bbbb.cccc"}}
        if req.get("mode") == "LOGOUT":
            return self._send(200, json.dumps({"status": "SUCCESS"}))
        if MODE == "catchall":
            return self._send(200, json.dumps(ok))
        if MODE == "nospace":
            return self._send(200, '{"status":205,"errType":"0","message":"","data":""}')
        if req.get("mode") == "LOGIN" and MODE == "vuln" and req.get("hashcode") is True:
            return self._send(200, json.dumps(ok), cookie="PHPSESSID=abc123; path=/")
        self._send(200, '{"status":130,"errType":"0","message":"","data":""}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
