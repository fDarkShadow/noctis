#!/usr/bin/env python3
# Mock for CVE-2020-35736 — Gate One /downloads directory traversal.
#
# GO_MODE
#   vuln    : /downloads/<..%2f...>etc/passwd (with the gateone_user cookie) returns passwd.
#   patched : same route, traversal is rejected (404).
#   blanket : tarpit returning passwd for every /downloads/ request.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("GO_MODE", "patched")
ROOT = "/opt/gateone/downloads"
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/auth":
            self._send(200, "<html>Gate One</html>", extra=[("Set-Cookie", "gateone_user=abc123; Path=/")])
            return
        if path.startswith("/downloads/"):
            if "gateone_user=" not in self.headers.get("Cookie", ""):
                self._send(401, "Unauthorized")
                return
            if MODE == "blanket":
                self._send(200, PASSWD, "text/plain")
                return
            if MODE == "vuln":
                target = posixpath.normpath(ROOT + "/" + unquote(path[len("/downloads/"):]))
                if target == "/etc/passwd":
                    self._send(200, PASSWD, "text/plain")
                    return
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
