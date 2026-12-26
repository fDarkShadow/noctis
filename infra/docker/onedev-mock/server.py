#!/usr/bin/env python3
"""OneDev mock (CVE-2024-45309), shaped on the real 11.0.8 / 11.0.9 images.

vuln: 11.0.8, anonymous access off, project "demo". patched: 11.0.9, anonymous access off.
listed: 11.0.8, anonymous access on, project "team/payments". listed_patched: 11.0.9, anonymous access on.
listed_blocked: 11.0.8 on the project list but the read is refused (version finding only).
catchall: every ~site path returns /etc/passwd (control must reject)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ONEDEV_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
LISTED = MODE.startswith("listed")
VERSION = "11.0.9" if MODE in ("patched", "listed_patched") else "11.0.8"
PROJECT = "team/payments" if LISTED else "demo"
STUB = "<!doctype html><html><head><script>  var redirect = '/~login';  window.location.replace(redirect);</script></head></html>"
LOGIN = "<!doctype html><html><head><title>OneDev - Git Server with CI/CD, Kanban, and Packages</title></head></html>"
LIST = ('<!doctype html><html><head><title>Projects - OneDev</title></head><body>'
        '<a target="_blank" class="sidebar-version" href="https://onedev.io">OneDev %s</a>'
        '<a class="mr-2" id="idb" href="/%s"><span>%s</span></a></body></html>') % (VERSION, PROJECT, PROJECT)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _file(self, data):
        self._send(200, data, "application/octet-stream",
                   {"Content-Disposition": 'inline; filename="..%252F..%252Fetc%252Fpasswd"'})

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            return self._send(200, LIST if LISTED else STUB)
        if path == "/~login":
            return self._send(200, LOGIN)
        if "/~site" in path:
            project, _, rest = path[1:].partition("/~site")
            if MODE == "catchall":
                return self._file(PASSWD)
            if project != PROJECT:
                return self._send(404, "Database entity not found", "text/plain")
            if "%2e%2e" in rest:
                if VERSION == "11.0.9" or MODE == "listed_blocked":
                    return self._send(500, "Invalid request path", "text/plain")
                if rest.endswith("/etc/passwd"):
                    return self._file(PASSWD)
            return self._send(200, "Site file not found: " + rest.lstrip("/"), "text/plain",
                              {"Content-Disposition": "inline"})
        return self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
