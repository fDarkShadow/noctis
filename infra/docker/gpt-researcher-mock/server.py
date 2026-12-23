#!/usr/bin/env python3
"""gpt-researcher /ws (CVE-2026-37006). GPTR_MODE: vuln (starts the client MCP command: the callback URL of the python one-liner is fetched), patched (RESTRICT_CLIENT_MCP_STDIO), other (another product with a /ws)."""
import base64, hashlib, json, os, re, threading, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("GPTR_MODE", "patched")
CALL = re.compile(r"urlopen\('(http://[^']+)'")


def fetch(url):
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        opener.open(url, timeout=10)
    except OSError:
        pass


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _read_frame(self):
        head = self.rfile.read(2)
        if len(head) < 2:
            return None
        size = head[1] & 0x7F
        if size == 126:
            size = int.from_bytes(self.rfile.read(2), "big")
        elif size == 127:
            return None
        mask = self.rfile.read(4) if head[1] & 0x80 else b"\0\0\0\0"
        data = self.rfile.read(size)
        return bytes(b ^ mask[i % 4] for i, b in enumerate(data)).decode("utf-8", "replace")

    def _send_frame(self, text):
        data = text.encode()
        size = bytes([len(data)]) if len(data) < 126 else b"\x7e" + len(data).to_bytes(2, "big")
        self.wfile.write(b"\x81" + size + data)
        self.wfile.flush()

    def _websocket(self):
        key = self.headers.get("Sec-WebSocket-Key", "")
        accept = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
        self.send_response(101)
        self.send_header("Upgrade", "websocket")
        self.send_header("Connection", "Upgrade")
        self.send_header("Sec-WebSocket-Accept", accept)
        self.end_headers()
        self.close_connection = True
        text = self._read_frame()
        if not text or not text.startswith("start "):
            return
        try:
            request = json.loads(text[6:])
        except ValueError:
            return
        if not request.get("task") or not request.get("report_type"):
            return
        self._send_frame('{"type":"logs","content":"starting_research","output":"Starting the research task"}')
        if MODE == "vuln" and request.get("mcp_enabled"):
            for config in request.get("mcp_configs", []):
                for arg in config.get("args", []):
                    found = CALL.search(arg)
                    if config.get("command") == "python3" and found:
                        threading.Thread(target=fetch, args=(found.group(1),), daemon=True).start()
        # Hold the connection until the client leaves.
        self.connection.settimeout(90)
        try:
            while self.rfile.read(1):
                pass
        except OSError:
            pass

    def do_GET(self):
        if self.path == "/":
            title = "Research Portal" if MODE == "other" else "GPT Researcher"
            return self._send(200, f"<!DOCTYPE html>\n<html><head>\n    <title>{title}</title>\n</head><body></body></html>", "text/html")
        if self.path == "/ws" and self.headers.get("Upgrade", "").lower() == "websocket":
            return self._websocket()
        self._send(404, '{"detail":"Not Found"}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
