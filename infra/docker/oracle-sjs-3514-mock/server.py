#!/usr/bin/env python3
"""Mock for Oracle Java System Web Server response splitting (CVE-2010-3514).

login/index/default/admin.jsp copy the ref parameter into the Location header.

Modes (SJS_3514_MODE):
  vuln     the decoded ref (CR/LF included) goes into Location verbatim.
  echo     CR/LF are NOT interpreted: ref is reflected in the body only (TN).
  patched  CR and LF are stripped from ref before it goes into Location.
"""
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SJS_3514_MODE", "patched")
PAGES = ("/login.jsp", "/index.jsp", "/default.jsp", "/admin.jsp")
SERVER = "Sun-Java-System-Web-Server/7.0"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _raw(self, data):
        self.wfile.write(data)

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        if u.path not in PAGES:
            body = b"Not found"
            self._raw(b"HTTP/1.0 404 Not Found\r\nServer: " + SERVER.encode() +
                      b"\r\nContent-Length: %d\r\n\r\n" % len(body) + body)
            return
        ref = q.get("ref", [""])[0]
        if MODE == "vuln":
            self._raw(("HTTP/1.0 302 Moved Temporarily\r\nServer: %s\r\nLocation: %s\r\n"
                       "Content-Length: 0\r\n\r\n" % (SERVER, ref)).encode())
        elif MODE == "patched":
            ref = ref.replace("\r", "").replace("\n", "")
            self._raw(("HTTP/1.0 302 Moved Temporarily\r\nServer: %s\r\nLocation: %s\r\n"
                       "Content-Length: 0\r\n\r\n" % (SERVER, ref)).encode())
        else:
            body = ("<html><body>ref=%s</body></html>" % ref.replace("\r", " ").replace("\n", " ")).encode()
            self._raw(b"HTTP/1.0 200 OK\r\nServer: " + SERVER.encode() +
                      b"\r\nContent-Type: text/html\r\nContent-Length: %d\r\n\r\n" % len(body) + body)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
