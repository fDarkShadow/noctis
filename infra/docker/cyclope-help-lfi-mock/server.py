#!/usr/bin/env python3
"""Mock for the Cyclope Employee Surveillance Solution help.php pag local file inclusion.

CYCLOPE_LFI_MODE
  vuln    : /help.php includes the file named by pag (NUL truncates).
  patched : the parameter is ignored.
  blanket : the passwd content for every request.
"""
import os
import posixpath
from urllib.parse import parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CYCLOPE_LFI_MODE", "patched")
ROOT = "/opt/cyclope/www/help/"
FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/bin/false\n",
}
ACTIVATE = ("<html><head><title>Cyclope - Activation</title></head><body>"
            "<h1>Cyclope Employee Surveillance Solution</h1></body></html>")
HELP = "<html><head><title>Cyclope Help</title></head><body>Cyclope Employee Surveillance</body></html>"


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
        path, _, query = self.path.partition("?")
        if MODE == "blanket":
            self._send(200, FILES["/etc/passwd"])
            return
        if path == "/activate.php":
            self._send(200, ACTIVATE)
            return
        if path != "/help.php":
            self._send(404, "not found")
            return
        pag = parse_qs(query).get("pag", [None])[0]
        if MODE == "vuln" and pag:
            pag = pag.split("\x00")[0]
            target = posixpath.normpath(ROOT + pag)
            if target in FILES:
                self._send(200, HELP + FILES[target])
                return
        self._send(200, HELP)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
