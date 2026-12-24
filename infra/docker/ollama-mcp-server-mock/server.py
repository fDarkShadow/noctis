#!/usr/bin/env python3
import base64, json, os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("OLLAMA_MCP_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _event(self, obj, sid=None):
        self._send(200, "event: message\ndata: " + json.dumps(obj) + "\n\n", "text/event-stream",
                   {"Mcp-Session-Id": sid} if sid else None)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        if VARIANT == "figma" and self.path.startswith("/messages"):
            return self._send(400, "No transport found for sessionId noctis")
        if self.path != "/mcp":
            return self._send(404, "Not found")
        try:
            msg = json.loads(raw)
        except ValueError:
            return self._send(400, "bad request")
        method, ident = msg.get("method"), msg.get("id")
        if method == "initialize":
            name = "other-server" if VARIANT == "other" else "ollama-mcp"
            return self._event({"jsonrpc": "2.0", "id": ident, "result": {"protocolVersion": "2025-03-26",
                               "capabilities": {"tools": {}}, "serverInfo": {"name": name, "version": "1.0.0"}}}, "mock-session")
        if self.headers.get("Mcp-Session-Id") != "mock-session":
            return self._send(400, "No valid session ID")
        if method != "tools/call":
            return self._send(202, "")
        args = msg["params"]["arguments"]
        value = str(next(iter(args.values())))
        if VARIANT == "echo":
            text = "unknown: " + value
        else:
            m = re.search(r"NOCTIS-'?\$\(\((\d+)\*(\d+)\)\)", value)
            if VULN and m:
                product = int(m.group(1)) * int(m.group(2))
                text = "NOCTIS-%d\n" % product
            else:
                text = "Failed to show model info: Command failed: ollama show " + value + "\nError: model not found"
        self._event({"jsonrpc": "2.0", "id": ident, "result": {"content": [{"type": "text", "text": text}]}})

    def do_DELETE(self):
        self._send(200, "")

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
