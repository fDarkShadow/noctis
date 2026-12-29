#!/usr/bin/env python3
"""Mock of FastX 3 for CVE-2025-57618 and FastX 4 for CVE-2025-57563.

FASTX_MODE  "vuln" serves any file through /error/assets/, "patched" answers 200 with an empty body,
            "catchall" returns a passwd file for every path, "other" is another product that serves passwd there
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("FASTX_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\n"
PRODUCT = "Portal" if MODE == "other" else "FastX"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == "/":
            self._send(200, "<html><head><title>%s</title></head><body>Sign in</body></html>" % PRODUCT, "text/html")
        elif self.path.startswith("/error/assets/"):
            name = unquote(self.path[len("/error/assets/"):])
            wanted = posixpath.normpath(posixpath.join("/usr/lib/fastx3/client/assets", name))
            if MODE == "patched":
                self._send(200, "")
            elif MODE == "catchall" or (name.startswith("../") and wanted == "/etc/passwd"):
                self._send(200, PASSWD)
            else:
                self._send(404, "Not found")
        elif self.path.startswith("/client/protocol/"):
            raw = self.path[len("/client/protocol/"):]
            wanted = posixpath.normpath(posixpath.join("/usr/lib/fastx/client/protocol", unquote(raw)))
            if MODE == "patched":
                self._send(200, "")
            elif MODE == "catchall" or ("..%2f" in raw and wanted == "/etc/passwd"):
                self._send(200, PASSWD)
            else:
                self._send(404, "Not found")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
