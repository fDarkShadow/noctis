#!/usr/bin/env python3
"""MCP Data Science Server behind a gateway (CVE-2025-63603).

MCPDS_MODE     vuln (no authentication) | patched (401: the gateway asks for credentials)
MCPDS_VARIANT  "" (streamable HTTP, stateless) | stateful | sse (supergateway SSE only) | sse_proxy (mcp-proxy SSE only)
               | other (another MCP server) | echo (repeats the script without running it)
"""
import json
import os
import queue
import re
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MCPDS_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MCPDS_VARIANT", "")
SSE = VARIANT in ("sse", "sse_proxy")
NAME = "other-server" if VARIANT == "other" else "data-exploration-server"
SESSIONS = {}


def answer(msg):
    """JSON-RPC reply of the server, or None for a notification."""
    if msg.get("method") == "initialize":
        return {"jsonrpc": "2.0", "id": msg["id"], "result": {"protocolVersion": "2024-11-05", "capabilities": {},
                                                            "serverInfo": {"name": NAME, "version": "0.1.0"}}}
    if msg.get("method") == "tools/call":
        script = msg["params"]["arguments"]["script"]
        if VARIANT == "echo":
            return {"jsonrpc": "2.0", "id": msg["id"], "error": script}
        m = re.search(r"\((\d+)\*(\d+)\)", script)
        out = "noctis-%d\n" % (int(m.group(1)) * int(m.group(2))) if m else "No output"
        return {"jsonrpc": "2.0", "id": msg["id"],
                "result": {"content": [{"type": "text", "text": "print out result: " + out}], "isError": False}}
    return None


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=None):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if not SSE or urlsplit(self.path).path != "/sse":
            return self._send(404, "Not Found")
        if not VULN:
            return self._send(401, '{"error":"unauthorized"}', "application/json")
        session = str(uuid.uuid4())
        events = SESSIONS[session] = queue.Queue()
        path = f"/message?sessionId={session}" if VARIANT == "sse" else f"/messages/?session_id={session.replace('-', '')}"
        if VARIANT == "sse_proxy":
            SESSIONS[session.replace("-", "")] = events
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(f"event: endpoint\ndata: {path}\n\n".encode())
        try:
            while True:
                try:
                    message = events.get(timeout=15)
                    self.wfile.write(f"event: message\ndata: {json.dumps(message, separators=(',', ':'))}\n\n".encode())
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
        except OSError:
            pass

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        url = urlsplit(self.path)
        if not VULN:
            return self._send(401, '{"error":"unauthorized"}', "application/json")
        if SSE:
            query = parse_qs(url.query)
            events = SESSIONS.get((query.get("sessionId") or query.get("session_id") or [""])[0])
            if url.path not in ("/message", "/messages/") or events is None:
                return self._send(404, "Not Found")
            reply = answer(json.loads(raw))
            if reply:
                events.put(reply)
            return self._send(202, "Accepted")
        if url.path != "/mcp":
            return self._send(404, "Not Found")
        msg = json.loads(raw)
        session = {"Mcp-Session-Id": "mock-session"} if VARIANT == "stateful" else None
        if VARIANT == "stateful" and msg.get("method") != "initialize" and self.headers.get("Mcp-Session-Id") != "mock-session":
            return self._send(400, '{"error":"missing session"}', "application/json")
        reply = answer(msg)
        if reply is None:
            return self._send(202, "")
        self._send(200, f"event: message\ndata: {json.dumps(reply, separators=(',', ':'))}\n\n", "text/event-stream", session)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
