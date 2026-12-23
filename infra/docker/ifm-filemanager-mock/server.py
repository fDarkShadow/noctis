#!/usr/bin/env python3
"""IFM mock: vuln (4.1.2), patched (4.2.0, CSRF token), nocurl, auth (login required) or other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("IFM_MODE", "patched")
PATH = os.environ.get("IFM_PATH", "/index.php")


def error(message):
    return '{"status":"ERROR","message":"' + message + '"}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE != "other" and self.path == PATH:
            self._send(200, "<html><head><title>IFM - improved file manager</title></head></html>", "text/html")
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1"))
        if MODE == "other" or self.path != PATH or form.get("api") != ["remoteUpload"]:
            return self._send(404, "Not Found")
        if MODE == "auth":
            return self._send(200, error("Not authenticated"), "application/json")
        if MODE == "patched":
            return self._send(200, error("Invalid CSRF token"), "application/json")
        # a name without a slash, or another method, would let a real IFM fetch and write a file
        if form.get("method") != ["curl"] or "/" not in form.get("filename", [""])[0]:
            return self._send(200, '{"status":"OK","message":"File successfully uploaded."}', "application/json")
        url = form.get("url", [""])[0]
        if MODE == "nocurl" and "@1.1.1.1" in url:
            return self._send(200, error("Error: cURL extention not installed."), "application/json")
        # 4.1.2 checks the host of the URL as sent, before urldecode()
        msg = "Invalid filename given." if "@1.1.1.1" in url else "This URL is not allowed."
        self._send(200, error(msg), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
