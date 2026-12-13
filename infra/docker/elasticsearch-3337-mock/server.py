#!/usr/bin/env python3
"""Elasticsearch site plugin traversal mock (CVE-2015-3337).

ES_MODE: vuln (site plugin "head" installed, ../ in /_plugin/ paths resolved against the host file
system) | patched (traversal answers 404) | blanket (honeypot: every path answers with a passwd file)
ES_OS: linux (default, /etc/passwd) | windows (/windows/win.ini)
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("ES_MODE", "patched")
HOST_OS = os.environ.get("ES_OS", "linux")
PLUGIN = "head"

FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
    "/windows/win.ini": "; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n",
}
if HOST_OS == "windows":
    FILES.pop("/etc/passwd")
else:
    FILES.pop("/windows/win.ini")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "blanket":
            self._send(200, "root:x:0:0:root:/root:/bin/bash\n[fonts]\n")
            return
        prefix = "/_plugin/%s/" % PLUGIN
        if path == prefix:
            self._send(200, "<html><title>Elasticsearch Head</title></html>")
        elif path.startswith(prefix) and MODE == "vuln":
            real = posixpath.normpath(path[len("/_plugin/%s" % PLUGIN):])
            if not real.startswith("/"):
                real = "/" + real
            if real in FILES:
                self._send(200, FILES[real])
            else:
                self._send(404, "not found")
        else:
            self._send(404, "No handler found for uri [%s]" % path)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
