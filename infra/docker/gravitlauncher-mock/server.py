#!/usr/bin/env python3
"""GravitLauncher LaunchServer file server (CVE-2026-54617). Modes: vuln, patched, windows, catchall, other."""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GRAVIT_MODE", "patched")
PASSWD = "root:x:0:0:root:/root:/bin/bash\n"
WIN_INI = "; for 16-bit app support\n[fonts]\n[extensions]\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/octet-stream"):
        data = body.encode()
        self.send_response(code)
        self.send_header("content-type", ct)
        self.send_header("content-length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _error(self, code, reason):
        self._send(code, f"Failure: {code} {reason}\r\n", "text/plain; charset=UTF-8")

    def do_GET(self):
        if MODE == "catchall":
            # Looks like the file server for a missing file, then hands out the files for any other path.
            if self.path.startswith("/noctis-"):
                return self._error(404, "Not Found")
            return self._send(200, PASSWD + WIN_INI)
        if MODE == "other":
            return self._send(404, "<html>Not found</html>", "text/html")
        if not self.path.startswith("/"):
            # The file server drops the first character, whatever it is.
            rest = posixpath.normpath(self.path)[1:]
            if rest.startswith("./.."):
                if MODE == "patched":
                    return self._error(403, "Forbidden")
                if MODE == "windows" and rest.endswith("/windows/win.ini"):
                    return self._send(200, WIN_INI)
                if MODE == "vuln" and rest.endswith("/etc/passwd"):
                    return self._send(200, PASSWD)
        self._error(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
