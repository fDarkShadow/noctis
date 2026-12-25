#!/usr/bin/env python3
"""MCP SSE mock for mcp-memory-service (CVE-2026-157276).

MEMORY_MODE: vuln (11.10.0, no authentication) | patched (401 without a key)
MEMORY_VARIANT: "" | loopback (11.11.0 still open, as on a loopback bind) | other (another MCP server)
"""
import json
import os
import queue
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MEMORY_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MEMORY_VARIANT", "")
VERSION = "11.11.0" if VARIANT == "loopback" else "11.10.0"
NAME = "memory-server" if VARIANT == "other" else "memory"
SESSIONS = {}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _refused(self):
        return not VULN and VARIANT != "loopback"

    def do_GET(self):
        if urlsplit(self.path).path != "/sse":
            return self._send(404, "Not Found")
        if self._refused():
            return self._send(401, '{"error":"unauthorized"}', "application/json")
        session = uuid.uuid4().hex
        events = SESSIONS[session] = queue.Queue()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(f"event: endpoint\r\ndata: /messages/?session_id={session}\r\n\r\n".encode())
        try:
            while True:
                try:
                    message = events.get(timeout=15)
                    self.wfile.write(f"event: message\r\ndata: {json.dumps(message, separators=(',', ':'))}\r\n\r\n".encode())
                except queue.Empty:
                    self.wfile.write(b": ping\r\n\r\n")
        except OSError:
            SESSIONS.pop(session, None)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0) or 0))
        url = urlsplit(self.path)
        if self._refused():
            return self._send(401, '{"error":"unauthorized"}', "application/json")
        events = SESSIONS.get(parse_qs(url.query).get("session_id", [""])[0])
        if url.path != "/messages/" or events is None:
            return self._send(404, "Not Found")
        request = json.loads(body)
        if request.get("method") == "initialize":
            events.put({"jsonrpc": "2.0", "id": request["id"], "result": {
                "protocolVersion": "2024-11-05", "capabilities": {},
                "serverInfo": {"name": NAME, "version": VERSION}}})
        elif request.get("method") == "tools/list":
            events.put({"jsonrpc": "2.0", "id": request["id"], "result": {
                "tools": [{"name": "memory_store", "inputSchema": {"type": "object"}}]}})
        self._send(202, "Accepted")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
