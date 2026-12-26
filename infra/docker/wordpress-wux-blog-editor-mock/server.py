#!/usr/bin/env python3
"""WordPress with Wux Blog Editor.

WUX_MODE: vuln (no token stored), configured (token stored, same code), patched (hypothetical fix: refuses, no upload route), absent (plugin off,
readme left), catchall (every URL answers a version number), other (another plugin in the folder).
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("WUX_MODE", "patched")
VERSION = os.environ.get("WUX_VERSION") or ("3.0" if MODE != "patched" else "3.1.0")
NS = "external-post-editor/v2"
TITLE = "Simple Editor" if MODE == "other" else "Wux Blog Editor"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        route = parse_qs(url.query).get("rest_route", [""])[0]
        if MODE == "catchall":
            return self.send(200, "3.0.0")
        if url.path == "/wp-content/plugins/wux-blog-editor/readme.txt":
            return self.send(200, "=== %s ===\nStable tag: %s\n" % (TITLE, VERSION))
        if MODE not in ("absent", "other"):
            if route == "/" + NS:
                names = ["autologin", "plugin-version"] + ([] if MODE == "patched" else ["image-upload"])
                routes = {"/%s/%s" % (NS, r): {} for r in names}
                return self.send(200, json.dumps({"routes": routes}).replace("/", "\\/"), "application/json")
            if route == "/" + NS + "/plugin-version":
                return self.send(200, "3.0.0" if MODE == "vuln" else "", "application/json")
        self.send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
