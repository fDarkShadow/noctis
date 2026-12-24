#!/usr/bin/env python3
# Mock for EnShare usbinteract.cgi.
#   ENSHARE_MODE=vuln    : the command injected in `path` "runs"; as on the device, its output is written
#                          before the CGI headers.
#   ENSHARE_MODE=patched : the parameter is taken literally, nothing runs.
#   ENSHARE_MODE=echo    : unrelated server that reflects the request body.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ENSHARE_MODE", "patched")
INJ = re.compile(rb'^action=7&path="noctis[0-9a-f]+"\|echo (NOCTIS)\$\(\((\d+)\*(\d+)\)\)\|\|"$')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/web/cgi-bin/usbinteract.cgi" and MODE != "echo":
            return self.send_error(404)
        out = b""
        m = INJ.match(body)
        if MODE == "vuln" and m:
            out = m.group(1) + str(int(m.group(2)) * int(m.group(3))).encode() + b"\r\n"
        tail = body if MODE == "echo" else b""
        self.wfile.write(b"HTTP/1.1 200 OK\r\n" + out + b"Content-type: text/html\r\n"
                         b"Connection: close\r\nServer: lighttpd/1.4.31\r\n\r\n" + tail)
        self.close_connection = True


if __name__ == "__main__":
    serve(Handler, HTTPServer)
