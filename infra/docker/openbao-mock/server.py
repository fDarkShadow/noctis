#!/usr/bin/env python3
"""OpenBao web UI and health endpoint. Modes: vuln (2.6.4), vuln_27 (2.7.1), patched (2.6.5), patched_27 (2.7.2), vuln_24 (2.4.0), patched_24 (2.4.1), other (HashiCorp Vault)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OPENBAO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        version = {"vuln": "2.6.4", "vuln_27": "2.7.1", "patched": "2.6.5",
                   "patched_27": "2.7.2", "vuln_24": "2.4.0", "patched_24": "2.4.1", "other": "1.20.4"}[MODE]
        path = self.path.split("?")[0]
        if path == "/ui/":
            title = "Vault" if MODE == "other" else "OpenBao"
            self._send(200, "<!DOCTYPE html><html><head><title>%s</title></head></html>" % title)
        elif path == "/v1/sys/health":
            self._send(200, '{"initialized":true,"sealed":false,"standby":false,"version":"%s",'
                       '"cluster_name":"vault-cluster-0","cluster_id":"0"}' % version, "application/json")
        else:
            self._send(404, '{"errors":[]}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
