#!/usr/bin/env python3
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("ACYM120466_MODE", "patched")
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        front = url.path == "/" and q.get("page") == ["acymailing_front"] and q.get("task") == ["unsubscribe"]
        if VARIANT == "catchall":
            return self._send(200, '{"message":"Nothing to do","type":"error","code":"1"}', "application/json")
        if not front or VARIANT == "other":
            return self._send(200, "<html><title>Just another WordPress site</title></html>")
        if VARIANT == "captcha":
            return self._send(200, '{"message":"Wrong captcha","type":"error","code":"1"}', "application/json")
        email = q.get("user[email]", [""])[0]
        if MODE == "vuln":
            msg = {"message": "The e-mail address %s is not in the list of subscribers" % email, "type": "error", "code": "1"}
        else:
            msg = {"message": "An email to verify your identity has been sent.<br />Please click on the link.", "type": "success", "code": "1"}
        self._send(200, json.dumps(msg, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
