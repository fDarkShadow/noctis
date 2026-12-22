#!/usr/bin/env python3
"""Mock Keylime registrar (CVE-2026-1709).

TLS on 443: vuln asks for a client certificate but does not require it
(CERT_OPTIONAL); patched requires one (CERT_REQUIRED). Port 80 is the
registration port, which refuses the agent list. KEYLIME_MODE=other answers
200 to everything without the Keylime envelope.
"""
import json
import os
import ssl
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import CERT_FILE, KEY_FILE

MODE = os.environ.get("KEYLIME_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, results, status="Success"):
        body = json.dumps({"code": code, "status": status, "results": results}).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "other":
            self._send(200, {"ok": True})
        elif path == "/version":
            self._send(200, {"current_version": "2.3",
                             "supported_versions": ["2.0", "2.1", "2.2", "2.3"]})
        elif path.startswith("/v2") and path.rstrip("/").endswith("/agents"):
            if self.server.server_port == 80:
                self._send(403, {}, "Forbidden")
            else:
                self._send(200, {"uuids": ["d432fbb3-d2f1-4a97-9ef7-75bd81c00000"]})
        else:
            self._send(404, {}, "Not Found")


if __name__ == "__main__":
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(CERT_FILE, KEY_FILE)
    ctx.load_verify_locations(cafile=CERT_FILE)
    ctx.verify_mode = ssl.CERT_REQUIRED if MODE == "patched" else ssl.CERT_OPTIONAL
    tls = ThreadingHTTPServer(("0.0.0.0", 443), Handler)
    tls.socket = ctx.wrap_socket(tls.socket, server_side=True, do_handshake_on_connect=False)
    threading.Thread(target=tls.serve_forever, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0", 80), Handler).serve_forever()
