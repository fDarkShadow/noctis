#!/usr/bin/env python3
"""SOUND4 upload.cgi file write (CVE-2022-50796, CVE-2023-53962). Modes: vuln, patched (keeps the base name in an upload folder), other (not SOUND4), catchall (200 for any path)."""
import os, re, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("SOUND4_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.25 (Unix)"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    files = {}

    def do_GET(self):
        if self.path in ("/", "/index.php"):
            name = "Media box" if MODE == "other" else "SOUND4 IMPACT"
            return self._send(200, f"<html><head><title>{name}</title></head><body><form method=\"post\"><input name=\"username\"><input name=\"password\"></form></body></html>")
        data = self.files.get(self.path)
        if data is not None:
            return self._send(200, data, "text/plain")
        if MODE == "catchall":
            return self._send(200, "<html>welcome</html>")
        self._send(404, "Not found")

    def do_POST(self):
        body = self._body()
        m = re.search(r'name="upgfile"; filename="([^"]*)"\r\n[^\r]*\r\n\r\n(.*?)\r\n--', body, re.S)
        if self.path != "/cgi-bin/upload.cgi" or not m:
            return self._send(404, "Not found")
        name, data = m.groups()
        if MODE in ("vuln", "other") and name.startswith("../") and "var/www/" in name:
            if len(self.files) < 100:
                self.files["/" + name.split("var/www/", 1)[1]] = data
        self._send(200, "<html>Upload done</html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
