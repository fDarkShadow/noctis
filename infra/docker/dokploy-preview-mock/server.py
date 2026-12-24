#!/usr/bin/env python3
"""Dokploy front-end files (CVE-2025-53825). Modes (DOKPLOY_MODE): vuln, patched (collaborator option present),
other (a Next.js application with the same preview settings that is not Dokploy)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("DOKPLOY_MODE", "patched")
BUILD = "noctisBuild_1-x"
CHUNK = "static/chunks/pages/dashboard/project/[projectId]/services/application/[applicationId]-2e94d84f920fb0ae.js"
TITLE = "Other PaaS" if MODE == "other" else "Dokploy"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(self.path.split("?")[0])
        if path == "/":
            self._send(308, "/register", "text/plain", [("Location", "/register")])
        elif path == "/register":
            self._send(200, f'<html><head><title>{TITLE}</title></head><body>'
                       f'<script src="/_next/static/{BUILD}/_buildManifest.js"></script></body></html>', "text/html")
        elif path == f"/_next/static/{BUILD}/_buildManifest.js":
            self._send(200, 'self.__BUILD_MANIFEST=function(s){return{"/dashboard/project/[projectId]/services/'
                       f'application/[applicationId]":[s,"{CHUNK}"]}}}}("a")', "application/javascript")
        elif path == f"/_next/{CHUNK}":
            extra = "previewRequireCollaboratorPermissions:!0," if MODE == "patched" else ""
            self._send(200, '(self.webpackChunk=[]).push({children:"Preview Deployment Settings",'
                       f'name:"previewWildcard",{extra}x:1}})', "application/javascript")
        else:
            self._send(404, "Not Found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
