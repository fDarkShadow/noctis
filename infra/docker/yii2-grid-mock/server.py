#!/usr/bin/env python3
"""Mock of a Yii2 application using yii2-grid (CVE-2026-151466). Modes: vuln (default key, debug off),
v31 (default key, 3.1 signed string), debug (own key, errors shown), patched (own key, debug off), echo (returns any posted content)."""
import os
import hashlib
import hmac
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("Y2G_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "nginx"
    sys_version = ""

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
        self.send_response(200)
        self.send_header("Set-Cookie", "PHPSESSID=abc123; path=/")
        self.send_header("Set-Cookie", "_csrf=c00kie; path=/; HttpOnly")
        body = b'<html><head><meta name="csrf-token" content="tok-EN_123=="></head><body></body></html>'
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        form = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
        name, content = form.get("export_filename", ""), form.get("export_content", "")
        if self.path != "/index.php?r=gridview%2Fexport%2Fdownload":
            return self._send(404, "Not found", "text/html")
        if MODE != "echo":
            cookie = self.headers.get("Cookie", "")
            if self.headers.get("X-CSRF-Token") != "tok-EN_123==" or "_csrf=c00kie" not in cookie:
                return self._send(400, "Bad Request (#400)", "text/html")
            key = "SET_A_SALT_FOR_YII2_GRID" if MODE in ("vuln", "v31") else "a-long-private-salt"
            data = "gridview" + name + form.get("export_mime", "") + form.get("export_encoding", "") + form.get("export_bom", "") + (form.get("export_config", "{}") if MODE == "v31" else "0")
            good = hmac.new(key.encode(), data.encode(), hashlib.sha256).hexdigest() + data
            if form.get("export_hash") != good:
                text = f"parameters seem to be tampered.\nOld Hash:x\nNew Hash:{good}\n" if MODE == "debug" else "An internal server error occurred."
                return self._send(500, text, "text/html")
        body = content.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Disposition", f"attachment; filename={name}.csv")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

if __name__ == "__main__":
    serve(Handler, HTTPServer)
