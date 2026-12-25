#!/usr/bin/env python3
import os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# HPE OneView ID pools command endpoint. vuln: "echo" starts, unknown commands do not;
# patched: hotfixed appliance (404); alwaystrue: claims every command started. Nothing is ever executed.
MODE = os.environ.get("ONEVIEW_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body=b"", ct="text/plain", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        if self.path == "/rest/appliance/version":
            return self._send(200, '{"softwareVersion":"9.20.00-0500000","modelNumber":"HPE OneView VM - VMware vSphere"}', "application/json")
        self._send(404, "not found")

    def do_PUT(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if self.path != "/rest/id-pools/executeCommand" or MODE == "patched":
            return self._send(404, "not found")
        if self.headers.get("Content-Type") != "application/json":
            return self._send(415, "unsupported media type")
        cmd = re.search(r'"cmd"\s*:\s*"([^"]*)"', body)
        cmd = cmd.group(1) if cmd else ""
        ok = "true" if MODE == "alwaystrue" or cmd.startswith("echo ") else "false"
        self._send(200, '{"type":"ExecutableCommand","cmd":"%s","result":%s}' % (cmd, ok), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
