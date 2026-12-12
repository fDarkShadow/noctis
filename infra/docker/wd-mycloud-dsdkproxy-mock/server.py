#!/usr/bin/env python3
import os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, "Not found")

    def do_POST(self):
        mode = os.environ.get("WDDSDK_MODE", "patched")
        n = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(n).decode("latin-1")
        if self.path != "/web/dsdk/DsdkProxy.php":
            self._send(404, "Not found")
            return
        if mode == "always":
            # honeypot: prints a fixed number whatever it is sent
            self._send(200, "<xml>1234567</xml>")
            return
        m = re.search(r"echo \$\(\((\d+)\*(\d+)\)\)", body)
        if mode == "vuln" and "isAdmin=1" in self.headers.get("Cookie", "") and m:
            self._send(200, "<xml>%d</xml>\n" % (int(m.group(1)) * int(m.group(2))))
        else:
            self._send(200, "<xml></xml>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
