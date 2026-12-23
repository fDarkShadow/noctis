#!/usr/bin/env python3
import base64, json, os, re, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

# BOOKIT_MODE: vuln | patched (task refused) | echo (same JSON for every task) | absent.
MODE = os.environ.get("BOOKIT_MODE", "patched")
DIR = os.environ.get("BOOKIT_DIR", "")
GUEST = '{"name":null,"username":null,"email":null}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if url.path != DIR + "/index.php" or MODE == "absent" or q.get("option") != ["com_booking"]:
            return self._send(404, "<title>Error: 404 Component not found.</title>")
        if MODE == "echo":
            return self._send(200, GUEST)
        if q.get("task") == ["getUserData"] and q.get("controller") == ["customer"]:
            if MODE == "vuln":
                return self._send(200, GUEST)
            return self._send(403, "You are not authorised to view this resource.")
        self._send(200, "<!DOCTYPE html><title>Home</title>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
