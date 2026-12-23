#!/usr/bin/env python3
"""Mock tts-be, NIAEFEUP timetable selector backend (CVE-2026-88065), behind its nginx /api/ prefix.

vuln: student/<n>/photo is served without login. patched: 403 (2.1.0).
other: a site answering every path with the same image.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("TTS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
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
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        if MODE == "other":
            if self.path == "/api/info/":
                return self._send(200, "{}", "application/json")
            if self.path == "/api/faculty/":
                return self._send(200, "[]", "application/json")
            return self._send(200, b"\xff\xd8\xff", "image/jpeg")
        if self.path == "/api/info/":
            return self._send(200, '{"date": "2026-09-01 10:00:00"}', "application/json")
        if self.path == "/api/faculty/":
            return self._send(200, '[{"acronym": "feup", "name": "FEUP"}]', "application/json")
        if self.path == "/api/student/0/photo":
            if MODE == "vuln":
                return self._send(200, "None", "image/jpeg")
            return self._send(403, "Autentica\u00e7\u00e3o necess\u00e1ria")
        self._send(404, "<h1>Not Found</h1>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
