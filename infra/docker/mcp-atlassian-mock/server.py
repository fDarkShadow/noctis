#!/usr/bin/env python3
"""mcp-atlassian SSE transport (CVE-2026-152979). MCPA_MODE: vuln (credential fallback on),
nofallback (vulnerable, tool calls refused), patched (401 without credentials) or other (an anonymous SSE MCP server that is another product)."""
import json
import os
import queue
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("MCPA_MODE", "patched")
SESSIONS = {}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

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
        if urlparse(self.path).path != "/sse":
            return self._send(404, "Not Found", "text/plain")
        if MODE == "patched":
            return self._send(401, '{"error": "Authentication required: no Atlassian credentials were provided."}')
        sid = uuid.uuid4().hex
        inbox = SESSIONS[sid] = queue.Queue()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Transfer-Encoding", "chunked")
        self.end_headers()
        try:
            self._chunk(f"event: endpoint\r\ndata: /messages/?session_id={sid}\r\n\r\n")
            while True:
                self._chunk(inbox.get(timeout=30))
        except (queue.Empty, OSError):
            pass
        finally:
            SESSIONS.pop(sid, None)
            self.close_connection = True

    def do_POST(self):
        url = urlparse(self.path)
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        inbox = SESSIONS.get(parse_qs(url.query).get("session_id", [""])[0])
        if url.path != "/messages/" or inbox is None:
            return self._send(404, "Could not find session", "text/plain")
        try:
            request = json.loads(body)
        except ValueError:
            return self._send(400, "Could not parse message", "text/plain")
        if "id" not in request:
            return self._send(202, "Accepted", "text/plain")
        if request.get("method") == "tools/call":
            text = "Error calling tool 'get_issue': Issue NOCTIS-0 does not exist or you do not have permission to see it."
            if MODE == "nofallback":
                text = ("Error calling tool 'get_issue': Jira client (fetcher) not available: refusing to serve "
                        "an unauthenticated request with the operator's global credentials.")
            result = {"jsonrpc": "2.0", "id": request["id"], "result": {
                "content": [{"type": "text", "text": text}], "isError": True}}
            self._send(202, "Accepted", "text/plain")
            return inbox.put("event: message\r\ndata: " + json.dumps(result, separators=(",", ":")) + "\r\n\r\n")
        name = "Other MCP" if MODE == "other" else "Atlassian MCP"
        reply = {"jsonrpc": "2.0", "id": request.get("id"), "result": {
            "protocolVersion": "2024-11-05", "capabilities": {"tools": {"listChanged": True}},
            "serverInfo": {"name": name, "version": "3.4.17"}}}
        self._send(202, "Accepted", "text/plain")
        inbox.put("event: message\r\ndata: " + json.dumps(reply, separators=(",", ":")) + "\r\n\r\n")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
