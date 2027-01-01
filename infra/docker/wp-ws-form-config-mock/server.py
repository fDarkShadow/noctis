#!/usr/bin/env python3
"""WS Form LITE: REST configuration route (public and administration views) and readme.txt.
WSF_MODE: vuln, patched, echo (same reply to both views), throttled (public view refused with 429), readme (REST disabled), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("WSF_MODE", "patched")
PUBLIC = '{"error":false,"data":{"meta_keys":{},"field_types":{},"settings_plugin":{},"settings_form":{},"frameworks":{},"parse_variables":{}}}'
ADMIN = ('{"error":false,"data":{"meta_keys":{},"field_types":{},"settings_plugin":{},"settings_form":{},"frameworks":{},'
         '"parse_variables":{},"parse_variable_help":[],"parse_variables_repairable":[],"actions":{},"data_sources":{},'
         '"templates_section":[]}}')
REFUSED = '{"error":true,"error_message":"Insufficient user capabilities (create_form)"}'

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-content/plugins/ws-form/readme.txt":
            name = "Another Plugin" if MODE == "other" else "WS Form LITE - Drag & Drop Contact Form Builder"
            version = "1.10.36" if MODE == "patched" else "1.10.35"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, version), "text/plain")
        route = url.path == "/wp-json/ws-form/v1/config/" or (url.path == "/" and query.get("rest_route") == ["/ws-form/v1/config/"])
        if not route or MODE in ("readme", "other"):
            return self._send(404, '{"code":"rest_no_route"}')
        admin = query.get("wsf_fia") == ["true"]
        if MODE == "echo":
            return self._send(200, ADMIN)
        if not admin:
            if MODE == "throttled":
                return self._send(429, "{}")
            return self._send(200, PUBLIC)
        if MODE in ("vuln", "throttled"):
            return self._send(200, ADMIN)
        return self._send(400, REFUSED)

if __name__ == "__main__":
    serve(Handler, HTTPServer)
