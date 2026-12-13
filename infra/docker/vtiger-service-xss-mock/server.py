#!/usr/bin/env python3
"""vtiger CRM vtigerservice.php mock — reflected 'service' parameter.

VTIGERSVC_MODE:
  vuln     — vtigerservice.php echoes service raw.
  patched  — service is HTML-encoded.
  echo     — not the product: every *.php echoes any parameter raw (controls must reject).
"""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("VTIGERSVC_MODE", "patched")


def esc(s):
    return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query, keep_blank_values=True)
        path = url.path[len("/vtigercrm"):] if url.path.startswith("/vtigercrm/") else url.path
        if MODE == "echo" and path.endswith(".php"):
            return self._send(200, "<html><body><b>No Service Configured for %s</b></body></html>" % "".join(v[0] for v in q.values()))
        if path == "/vtigerservice.php":
            val = q.get("service", [""])[0]
            shown = val if MODE == "vuln" else esc(val)
            return self._send(200, "<html><body><h1><b>No Service Configured for  %s</h1></body></html>" % shown)
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
