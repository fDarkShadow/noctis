#!/usr/bin/env python3
import json, os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve
import queue, uuid

# vuln: SSE transport open although an access token is configured. patched: /sse requires the token.
# removed: 1.0.1, no SSE transport. other: another MCP server with an open SSE transport.
MODE = os.environ.get("BCMCP_MODE", "patched")
NAME = "other-api-mcp" if MODE == "other" else "bigcommerce-api-mcp"
SESSIONS = {}
TOOLS = [{"name": "get_all_products", "description": "Retrieve all products"}]

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json", headers=None):
        if isinstance(body, (dict, list)): body = json.dumps(body, separators=(",", ":"))
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items(): self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/health":
            key = "name" if MODE == "removed" else "server"
            self._send(200, {"status": "healthy", key: NAME, "version": "1.0.1" if MODE == "removed" else "0.1.0"})
        elif self.path == "/sse" and MODE == "patched":
            self._send(401, {"jsonrpc": "2.0", "error": {"code": -32001, "message": "Unauthorized: Missing or invalid authorization header"}, "id": None})
        elif self.path == "/sse" and MODE != "removed":
            sid = str(uuid.uuid4())
            SESSIONS[sid] = q = queue.Queue()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.send_header("Connection", "close")
            self.end_headers()
            self.close_connection = True
            try:
                self.wfile.write(f"event: endpoint\ndata: /messages?sessionId={sid}\n\n".encode())
                self.wfile.flush()
                self.wfile.write(f"event: message\ndata: {q.get(timeout=30)}\n\n".encode())
                self.wfile.flush()
            except (OSError, queue.Empty):
                pass
            finally:
                SESSIONS.pop(sid, None)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        q = SESSIONS.get(self.path.partition("sessionId=")[2])
        if not self.path.startswith("/messages?") or q is None:
            return self._send(404, "Not found", "text/plain")
        q.put(json.dumps({"result": {"tools": TOOLS}, "jsonrpc": "2.0", "id": req.get("id")}, separators=(",", ":")))
        self._send(202, "Accepted", "text/plain")

if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
