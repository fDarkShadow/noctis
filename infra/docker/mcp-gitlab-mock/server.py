#!/usr/bin/env python3
"""@zereight/mcp-gitlab SSE transport mock for CVE-2026-61560 (replies copied from real 2.1.26 / 2.1.27).

MCPGL_MODE: vuln (2.1.26, stream open), patched (2.1.27 with SSE_AUTH_TOKEN, 401), optout (2.1.27 with
authentication switched off), nohealth (1.0.60, no /health), other (another MCP server over SSE).
"""
import json
import os
import queue
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MCPGL_MODE", "patched")
VERSION = {"vuln": "2.1.26", "nohealth": "1.0.60"}.get(MODE, "2.1.27")
NAME = "another-mcp-server" if MODE == "other" else "better-gitlab-mcp-server"
SESSIONS = {}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _chunk(self, text):
        data = text.encode()
        self.wfile.write(b"%x\r\n%s\r\n" % (len(data), data))
        self.wfile.flush()

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/health" and MODE != "nohealth":
            self._send(200, json.dumps({"status": "healthy", "version": VERSION, "transport": "sse"},
                                       separators=(",", ":")))
        elif path != "/sse":
            self._send(404, "Not found", "text/plain")
        elif MODE == "patched":
            self._send(401, '{"error":"SSE authentication required"}')
        else:
            sid = str(uuid.uuid4())
            SESSIONS[sid] = queue.Queue()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self.close_connection = True
            try:
                self._chunk("event: endpoint\ndata: /messages?sessionId=%s\n\n" % sid)
                self._chunk("event: message\ndata: %s\n\n" % SESSIONS[sid].get(timeout=30))
            except (OSError, queue.Empty):
                pass

    def do_POST(self):
        parts = urlsplit(self.path)
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        sid = parse_qs(parts.query).get("sessionId", [""])[0]
        if parts.path != "/messages" or sid not in SESSIONS:
            self._send(404, "Not found", "text/plain")
            return
        SESSIONS[sid].put(json.dumps({"result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}},
                                                 "serverInfo": {"name": NAME, "version": VERSION}},
                                      "jsonrpc": "2.0", "id": 1}, separators=(",", ":")))
        self._send(202, "Accepted", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
