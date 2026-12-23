#!/usr/bin/env python3
"""MikroTik RouterOS version mock for CVE-2026-84411: WebFig home page (HTTP/HTTPS) and FTP greeting (21).

MTK_VERSION  RouterOS version (default: 7.23.7 for MODE=vuln, 7.23.8 for patched).
MTK_PAGE     versioned (default) | noversion (identified page, version only on FTP) | other (not RouterOS).
"""
import os
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VERSION = os.environ.get("MTK_VERSION") or ("7.23.7" if os.environ.get("MODE") == "vuln" else "7.23.8")
PAGE = os.environ.get("MTK_PAGE", "versioned")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        heading = "<h2>RouterOS v%s</h2>" % VERSION if PAGE == "versioned" else ""
        body = ("<html><head><title>X</title></head><body>%s<h1>RouterOS router configuration page</h1>"
                '<a href="http://www.mikrotik.com">mikrotik</a><button>Login</button></body></html>') % heading
        if PAGE == "other":
            body = "<html><body><h2>RouterOS v7.1</h2> a blog about routers</body></html>"
        data = body.encode()
        self.send_response(200 if self.path == "/" else 404)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


class Ftp(socketserver.BaseRequestHandler):
    def handle(self):
        self.request.sendall(("220 MikroTik FTP server (MikroTik %s) ready\r\n" % VERSION).encode())


class FtpServer(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    ftp = FtpServer(("0.0.0.0", int(os.environ.get("FTP_PORT", "21"))), Ftp)
    threading.Thread(target=ftp.serve_forever, daemon=True).start()
    serve(Handler, HTTPServer)
