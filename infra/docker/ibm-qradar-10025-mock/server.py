#!/usr/bin/env python3
"""IBM QRadar CVE-2026-10025 mock: console login page plus a syslog listener on UDP/TCP 514.

QRADAR_MODE
  vuln     an XML event's external entity is fetched
  patched  events are read and ignored
  udp/tcp  like vuln, but only that transport resolves the entity
  scanner  the URL in the event is fetched by a non-Java client (must not be reported)
  other    vulnerable listener behind a page that is not QRadar (must not be reported)
"""
import os
import re
import socketserver
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("QRADAR_MODE", "patched")
ENTITY = re.compile(rb'<!ENTITY\s+\w+\s+SYSTEM\s+"(http://[^"]+)"')


def ingest(data, transport):
    m = ENTITY.search(data)
    if m and MODE in ("vuln", "other", "scanner", transport):
        try:
            agent = "url-scanner" if MODE == "scanner" else "Java/1.8.0"
            req = urllib.request.Request(m.group(1).decode(), headers={"User-Agent": agent})
            urllib.request.urlopen(req, timeout=5).read()
        except OSError:
            pass


class Udp(socketserver.BaseRequestHandler):
    def handle(self):
        ingest(self.request[0], "udp")


class Tcp(socketserver.StreamRequestHandler):
    timeout = 5

    def handle(self):
        ingest(self.rfile.readline(8192), "tcp")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path == "/console/logon.jsp":
            title = b"<h1>Another console</h1>" if MODE == "other" else b"<h1>Login To QRadar</h1>"
            body, code = b"<html><head><title>Login Page</title></head><body>" + title + b"</body></html>", 200
        else:
            body, code = b"Not found", 404
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    for cls, handler in ((socketserver.ThreadingUDPServer, Udp), (socketserver.ThreadingTCPServer, Tcp)):
        cls.allow_reuse_address = True
        srv = cls(("0.0.0.0", int(os.environ.get("SYSLOG_PORT", "514"))), handler)
        threading.Thread(target=srv.serve_forever, daemon=True).start()
    serve(Handler, HTTPServer)
