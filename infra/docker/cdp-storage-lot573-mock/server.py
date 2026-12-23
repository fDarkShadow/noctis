#!/usr/bin/env python3
"""Mock for the CVE-2026-142226 / 142241 / 142319 / 142320 / 142489 tests.

LOT573_PRODUCT picks the product, LOT573_MODE (vuln|patched) its release,
LOT573_VARIANT: "other" (another product), "catchall" (answers everything with
the same page), "noauth" (server without authentication), "no_eval" (inspector
without WebSocket), "auth_root" (Weborf asking for a password), "index" (Weborf redirecting its root to an index
file), "no_list" (inspector whose target list is refused).
"""
import base64
import hashlib
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("LOT573_PRODUCT", "")
VULN = os.environ.get("LOT573_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT573_VARIANT", "")
TARGET = "1ef1bdff-960f-4695-9c52-5d180b56e281"
UNAUTH = '{"success":false,"error":"Unauthorized: a valid token is required to access this resource."}'


def compact(value):
    return json.dumps(value, separators=(",", ":"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def version_string(self):
        if PRODUCT == "weborf" and VARIANT != "other":
            return "weborf/1.5 (GNU/Linux)" if VULN else "weborf/1.8 (GNU/Linux)"
        return "mock"

    def _send(self, code, body="", ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if VARIANT == "catchall":
            return self._send(200, "<html><title>Welcome</title><body>Home</body></html>", "text/html")
        url = urlsplit(self.path)
        if VARIANT == "other" and PRODUCT != "weborf":
            return self._send(404, "Not found", "text/plain")
        handler = getattr(self, "get_" + PRODUCT, None)
        if handler is None:
            return self._send(404, "Not found", "text/plain")
        return handler(url)

    def get_dsh(self, url):
        if self.headers.get("Upgrade", "").lower() == "websocket":
            return self.websocket(url)
        # The fixed layout does not exist upstream: the patched host has no inspector at all.
        if VULN and url.path == "/json/version":
            return self._send(200, compact({"Browser": "dsh-experimental-inspector/0", "Protocol-Version": "1.3"}))
        if VULN and url.path == "/json/list":
            if VARIANT == "no_list":
                return self._send(403, "forbidden", "text/plain")
            return self._send(200, compact([{"id": TARGET, "title": "DeepSeek Harness Host",
                                             "webSocketDebuggerUrl": f"ws://127.0.0.1:9230/devtools/page/{TARGET}"}]))
        return self._send(404, "not found", "text/plain")

    def websocket(self, url):
        self.close_connection = True
        if not VULN or VARIANT == "no_eval" or url.path != f"/devtools/page/{TARGET}":
            return self._send(403, "forbidden", "text/plain")
        key = self.headers.get("Sec-WebSocket-Key", "")
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                         b"Sec-WebSocket-Accept: " + accept + b"\r\n\r\n")
        self.wfile.flush()
        head = self.rfile.read(2)
        length = head[1] & 0x7F
        if length == 126:
            length = int.from_bytes(self.rfile.read(2), "big")
        mask = self.rfile.read(4)
        payload = bytes(b ^ mask[i % 4] for i, b in enumerate(self.rfile.read(length)))
        match = re.search(rb"'NOCTIS'\+\((\d+)\*(\d+)\)", payload)
        value = f"NOCTIS{int(match[1]) * int(match[2])}" if match else ""
        reply = compact({"id": 1, "result": {"result": {"type": "string", "value": value}}}).encode()
        self.wfile.write(bytes([0x81, len(reply)]) + reply)
        self.wfile.flush()

    def get_mercury(self, url):
        if url.path == "/login":
            return self._send(200, "<html><head><title>Mercury</title></head></html>", "text/html")
        if url.path == "/api/status":
            return self._send(200, "{}") if VARIANT == "noauth" else self._send(403, '{"message": "Forbidden"}')
        if url.path.startswith("/api/contents/"):
            name = unquote(url.path[len("/api/contents/"):])
            if VULN or VARIANT == "noauth":
                return self._send(404, json.dumps({"message": f"No such file or directory: {name}", "reason": None}))
            return self._send(403, '{"message": "Forbidden", "reason": null}')
        return self._send(404, "{}")

    def get_palmr_providers(self, url):
        if url.path == "/api/auth/providers/all":
            if not VULN:
                return self._send(401, UNAUTH)
            return self._send(200, compact({"success": True, "data": [
                {"id": "a", "name": "google", "clientSecret": None, "authorizationEndpoint": "https://x.invalid/a"}]}))
        return self._send(404, '{"error":"Not Found"}')

    def get_palmr_storage(self, url):
        if url.path == "/app/info":
            return self._send(200, compact({"appName": "Palmr.", "appDescription": "x", "firstUserAccess": False}))
        if url.path == "/s3/exists":
            if not VULN:
                return self._send(401, UNAUTH)
            name = parse_qs(url.query).get("objectName", [""])[0]
            return self._send(200, compact({"exists": False, "objectName": name}))
        return self._send(404, '{"error":"Not Found"}')

    def get_weborf(self, url):
        if VARIANT == "auth_root":
            return self._send(401, "Authorization required", "text/html")
        path = unquote(url.path)
        if not VULN:
            path = re.split("[\r\n]", path)[0]
        if path == "/":
            return self._send(303 if VARIANT == "index" else 200, "<html>index</html>", "text/html")
        return self._send(404, "Page not found", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
