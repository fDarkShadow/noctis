#!/usr/bin/env python3
"""Mock of a TLS-enabled web server's plain-HTTP port.

PLAINTLS_MODE:
  vuln     Apache complaint page "You're speaking plain HTTP to an SSL-enabled server" (400)
  nginx    nginx complaint page "The plain HTTP request was sent to HTTPS port" (400)
  patched  a normal 200 page
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PLAINTLS_MODE", "patched")
APACHE = ("<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head><title>400 Bad Request</title></head>"
          "<body><h1>Bad Request</h1><p>Your browser sent a request that this server could not understand.<br />"
          "Reason: You're speaking plain HTTP to an SSL-enabled server port.<br />"
          "Instead use the HTTPS scheme to access this URL, please.<br /></p></body></html>")
NGINX = ("<html><head><title>400 The plain HTTP request was sent to HTTPS port</title></head>"
         "<body><center><h1>400 Bad Request</h1></center><center>The plain HTTP request was sent to HTTPS port</center>"
         "<hr><center>nginx</center></body></html>")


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
        if MODE == "vuln":
            return self._send(400, APACHE)
        if MODE == "nginx":
            return self._send(400, NGINX)
        self._send(200, "<html><body>welcome</body></html>")

    do_POST = do_GET


if __name__ == "__main__":
    serve(Handler, HTTPServer)
