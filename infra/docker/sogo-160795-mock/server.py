#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN = os.environ.get("SOGO_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
PASSWD = "root:x:0:0:root:/root:/bin/sh\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VARIANT == "other":
            return self._send(200, "<html><title>Portal</title><p>Version 5.0.1</p></html>")
        if self.path == "/SOGo/":
            version = "5.12.14" if VULN or VARIANT in ("backport", "catchall") else "5.12.15"
            return self._send(200, '<html><title sg-default="SOGo">SOGo</title><link rev="made" '
                              'href="mailto:support@sogo.nu" /><script id="aboutBox.html" type="text/ng-template">\n'
                              '<p><a href="http://sogo.nu/">sogo.nu</a></p>\n<p>Version %s (202610010000)</p>\n'
                              '</script></html>' % version)
        prefix = "/SOGo/WebServerResources/"
        if VARIANT == "catchall":
            return self._send(200, PASSWD, "text/plain")
        if not self.path.startswith(prefix):
            return self._send(404, "Not found")
        name = self.path[len(prefix):]
        if VARIANT == "blocked" and "\\" in name:
            return self._send(403, "Forbidden")
        parts = name.split("\\")
        if VULN and VARIANT != "backport" and parts[0] == ".." and parts[-2:] == ["etc", "passwd"]:
            return self._send(200, PASSWD, "application/octet-stream")
        self._send(404, "<h3>Resource not found</h3><pre>Name: x\nLanguages: ()</pre>", "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
