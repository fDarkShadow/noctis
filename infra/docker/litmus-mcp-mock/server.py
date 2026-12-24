#!/usr/bin/env python3
"""Litmus MCP server SSE transport (CVE-2025-56405). LITMUS_MODE:
  vuln           anonymous session with the 0.0.1 tool set
  patched        401 without credentials
  other          anonymous Litmus session without the 0.0.1 configuration tools
  other_product  anonymous SSE MCP server of another product
"""
import json
import os
import queue
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("LITMUS_MODE", "patched")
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
            return self._send(401, '{"error": "Authentication required: missing credentials"}')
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
        if request.get("method") == "tools/list":
            names = ["get_litmusedge_driver_list", "get_devicehub_devices"]
            if MODE != "other":
                names += ["update_environment_config", "get_current_environment_config"]
            result = {"tools": [{"name": n, "inputSchema": {"type": "object"}} for n in names]}
        else:
            server = "Other MCP" if MODE == "other_product" else "LitmusMCPServer"
            result = {"protocolVersion": "2024-11-05", "capabilities": {"tools": {"listChanged": False}},
                      "serverInfo": {"name": server, "version": "1.8.0"}}
        reply = {"jsonrpc": "2.0", "id": request["id"], "result": result}
        self._send(202, "Accepted", "text/plain")
        inbox.put("event: message\r\ndata: " + json.dumps(reply, separators=(",", ":")) + "\r\n\r\n")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
