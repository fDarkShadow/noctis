#!/usr/bin/env python3
"""GFI Kerio Control mock (CVE-2025-34070): GFIAgent on 7995/7996, web interface on 80/443.
Modes: vuln (9.4.5), patched (9.5.0 and agent asks for authentication), open-id (identifier readable,
forwarding refused), public (admin served without identifier), other (generic site listing UUIDs)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from mocklib import serve

MODE = os.environ.get("KERIO34070_MODE", "patched")

APP_ID = "6f1c2a9e-0b7d-4c5a-9e21-3d4f5a6b7c8d"
EMBEDDED = {"Server": "Kerio Control Embedded Web Server"}
ADMIN = "<html><head><title>Kerio Control Administration</title></head><body></body></html>"


class Handler(BaseHTTPRequestHandler):
    server_version = "mock"
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", extra=None):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        port = self.server.server_port
        if MODE == "other":
            if self.path in ("/appliances", "/proxy/admin/"):
                self._send(200, "<title>Inventory</title>" + APP_ID)
            else:
                self._send(404, "Not found")
            return
        if port in (7995, 7996):
            if MODE == "patched":
                self._send(401, "Unauthorized")
            elif self.path == "/appliances" and port == 7995:
                self._send(200, '[{"id":"%s"}]' % APP_ID, "application/json")
            elif self.path == "/proxy/admin/" and port == 7996 and MODE != "open-id":
                if MODE == "public" or self.headers.get("app-id") == APP_ID:
                    self._send(200, ADMIN)
                else:
                    self._send(401, "Unauthorized")
            else:
                self._send(404, "Not found")
            return
        version = "9.5.0-9000" if MODE == "patched" else "9.4.5-8526"
        if self.path == "/login":
            self._send(200, "<html><script>var kerio = {};</script><script src='kerio.engine.js'></script></html>", extra=EMBEDDED)
        elif self.path == "/weblib/int/webAssist/webAssist.js":
            self._send(200, "this.k_version = '%s';" % version, "application/javascript", EMBEDDED)
        else:
            self._send(404, "Not found", extra=EMBEDDED)


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    import threading

    for agent_port in (7995, 7996):
        agent = Server(("0.0.0.0", agent_port), Handler)
        threading.Thread(target=agent.serve_forever, daemon=True).start()
    serve(Handler, Server)
