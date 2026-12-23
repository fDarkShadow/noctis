#!/usr/bin/env python3
"""Lantronix XPress DR: UDP 30718 setup-record query and web manager navigation page.

XDR_MODE: vuln (answers F8), patched (port 30718 disabled), other (another Lantronix model, answers F8).
"""
import os
import socket
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

MODE = os.environ.get("XDR_MODE", "patched")
MODEL = "UDS1100" if MODE == "other" else "XPress DR"


def udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("0.0.0.0", int(os.environ.get("XDR_UDP_PORT", "30718"))))
    while True:
        data, addr = s.recvfrom(2048)
        if MODE != "patched" and data == b"\x00\x00\x00\xf8":
            s.sendto(b"\x00\x00\x00\xf9" + bytes([192, 0, 2, 10]) + bytes(116), addr)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/navigation.html":
            code, body = 200, ('<HTML><TITLE>Lantronix ThinWeb Manager</TITLE><body><font><b>%s</b></font>'
                               '<br><br></body></HTML>' % MODEL)
        elif self.path == "/":
            code, body = 200, "<html><title>Lantronix Web Manager</title><frameset></frameset></html>"
        else:
            code, body = 404, "Not Found"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    threading.Thread(target=udp, daemon=True).start()
    HTTPServer(("0.0.0.0", int(os.environ.get("XDR_HTTP_PORT", "80"))), Handler).serve_forever()
