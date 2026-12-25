#!/usr/bin/env python3
import os, re, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# MITRE Caldera /file/download agent build. vuln: the sleep in the external linker flag runs; patched: the
# header is refused; nogo: no Go toolchain, the stored agent is served at once whatever the header holds.
MODE = os.environ.get("CALDERA_MODE", "patched")

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body=b"", ct="text/plain", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_HEAD(self):
        if self.path != "/file/download":
            return self._send(404, "not found")
        name = self.headers.get("file", "")
        server = self.headers.get("server", "")
        built = [("CONTENT-DISPOSITION", "attachment; filename=sandcat.go-linux"), ("FILENAME", "sandcat.go-linux")]
        if name != "sandcat.go":
            return self._send(404, "File not found")
        if MODE == "patched" and " " in server:
            return self._send(404, "Invalid characters in server LDFLAG value")
        flag = re.fullmatch(r"""noctis -linkmode=external -extld "sh -c 'sleep (\d); false'\"""", server)
        if MODE == "vuln" and flag:
            time.sleep(int(flag.group(1)))
        self._send(200, "agent", "application/octet-stream", built)

    do_GET = do_HEAD


if __name__ == "__main__":
    serve(Handler, HTTPServer)
