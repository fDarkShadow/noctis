#!/usr/bin/env python3
"""Meshery file read CVE-2026-65919: vuln (v1.0.56), patched (v1.0.57), vuln_login (old build, read refused by a proxy), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MESHERY_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if code != 204 and self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        build = "v1.0.57" if MODE == "patched" else "v1.0.56"
        if MODE == "other":
            if path == "/api/system/version":
                return self._send(200, '{"version":"2.1.0"}', "application/json")
            return self._send(200, "root:x:0:0:root:/root:/bin/bash\n", "text/plain")
        if path == "/api/system/version":
            return self._send(200, '{"build":"%s","commitsha":"c3cf2306","releaseChannel":"stable"}\n' % build, "application/json")
        if path == "/api/system/fileView" and query == "file=/etc/passwd":
            if MODE == "vuln":
                return self._send(200, "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n", "text/plain")
            if MODE == "patched":
                return self._send(400, '{"error":"Unsafe file path requested","longDescription":["file path is outside allowed directories"]}', "application/json")
            return self._send(302, "<a href=\"/user/login\">Found</a>.\n", headers={"Location": "/user/login"})
        self._send(404, "404 page not found\n", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
