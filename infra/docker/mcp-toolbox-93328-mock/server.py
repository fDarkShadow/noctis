#!/usr/bin/env python3
"""MCP Toolbox /mcp replies, as observed on the real 1.4.0 and 1.5.0 binaries (the restricted mode is synthetic: any
reply without the open() error)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln | patched (1.5.0) | no_upload (vulnerable version, no upload tool) | restricted (path refused)
MODE = os.environ.get("TOOLBOX93328_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if self.path != "/mcp":
            return self._send(404, {"error": "not found"})
        rid, method = req.get("id"), req.get("method")
        version = "1.5.0" if MODE == "patched" else "1.4.0"
        if method == "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": {},
                      "serverInfo": {"name": "Toolbox", "version": version + "+binary.linux.amd64.lab"}}
        elif method == "tools/list":
            tools = [{"name": "show_objects", "description": "List objects", "inputSchema": {"type": "object", "properties": {
                "bucket": {"type": "string", "description": "Name of the Cloud Storage bucket to list objects from."}}}}]
            if MODE != "no_upload":
                tools.append({"name": "push_file", "description": "Upload a local file", "inputSchema": {"type": "object", "properties": {
                    "bucket": {"type": "string", "description": "Name of the Cloud Storage bucket to upload into."}}}})
            result = {"tools": tools}
        else:
            source = req.get("params", {}).get("arguments", {}).get("source", "")
            if MODE == "restricted":
                text = "local path %s is outside the allowed roots" % source
            else:
                text = 'local file or directory not found: failed to open source "%s": open %s: no such file or directory' % (source, source)
            result = {"content": [{"type": "text", "text": text}], "isError": True}
        self._send(200, {"jsonrpc": "2.0", "id": rid, "result": result})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
