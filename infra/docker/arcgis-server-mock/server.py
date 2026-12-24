#!/usr/bin/env python3
"""Esri ArcGIS Server REST info mock.

ARCGIS_MODE:    vuln (release 11.3), patched (11.4) or other (another JSON API).
ARCGIS_VERSION: overrides the release.
ARCGIS_CONTEXT: the web context, "arcgis" (default) or "server" (web adaptor).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ARCGIS_MODE", "patched")
VERSION = os.environ.get("ARCGIS_VERSION") or ("11.3.0" if MODE == "vuln" else "11.4.0")
CONTEXT = os.environ.get("ARCGIS_CONTEXT", "arcgis")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != f"/{CONTEXT}/rest/info?f=json":
            self._send(404, "{}")
        elif MODE == "other":
            self._send(200, json.dumps({"currentVersion": 11.3, "fullVersion": VERSION}))
        else:
            self._send(200, json.dumps({
                "currentVersion": float(".".join(VERSION.split(".")[:2])),
                "fullVersion": VERSION,
                "soapUrl": "https://gis.example.test/arcgis/services",
                "authInfo": {"isTokenBasedSecurity": True},
            }))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
