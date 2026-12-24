#!/usr/bin/env python3
# Mock for the "Cross Web Server" CCTV-DVR command injection in the language-file URL.
#
#   CDR_MODE=vuln    : GET /language/<name>${IFS}&&echo${IFS}$((A*B))>FILE&&tar${IFS}/string.js runs the
#                      injected shell line (the shapes the feed sends: write FILE with the product, or
#                      `rm FILE`) and answers "Cross couldn't find this file". The web root is
#                      /mnt/mtd, so GET /../../../../../../../mnt/mtd/FILE serves the written file.
#   CDR_MODE=patched : the shell metacharacters are rejected (404), nothing is written.
# Every reply carries "Server: Cross Web Server", as the real firmware does.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

VULN = os.environ.get("CDR_MODE", "patched") == "vuln"
FILES = {}
ECHO = re.compile(r"^/language/[A-Za-z]+\$\{IFS\}&&echo\$\{IFS\}\$\(\((\d+)\*(\d+)\)\)>(noctis[0-9a-f]+)&&tar\$\{IFS\}/string\.js$")
RM = re.compile(r"^/language/[A-Za-z]+\$\{IFS\}&&rm\$\{IFS\}(noctis[0-9a-f]+)&&tar\$\{IFS\}/string\.js$")


class Handler(BaseHTTPRequestHandler):
    server_version = "Cross Web Server"
    sys_version = ""

    def log_message(self, *args): pass

    def version_string(self):
        return "Cross Web Server"

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(self.path)
        m = ECHO.match(path)
        if VULN and m:
            FILES[m.group(3)] = str(int(m.group(1)) * int(m.group(2))) + "\n"
            return self._send(404, "Cross couldn't find this file")
        r = RM.match(path)
        if VULN and r:
            FILES.pop(r.group(1), None)
            return self._send(404, "Cross couldn't find this file")
        name = path.rsplit("/mnt/mtd/", 1)[-1]
        if VULN and "/mnt/mtd/" in path and name in FILES:
            return self._send(200, FILES[name])
        if path.startswith("/language/"):
            return self._send(404, "Cross couldn't find this file")
        self._send(200, "<html><body>DVR</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
