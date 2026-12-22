#!/usr/bin/env python3
"""KiloView encoder HTTP API mock (CVE-2026-1453). KILOVIEW_MODE: vuln (account list without login) /
version (list refused, affected softwareVersion) / patched (both refused) / newer (list refused, unlisted version) /
other (answers every path with the same {"result":"ok"} JSON)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve


class Base(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


MODE = os.environ.get("KILOVIEW_MODE", "patched")
USERS = '{"result":"ok","data":[{"id":"admin","create_time":"1970-01-01 00:00:00","alias":"Admin"}]}'
DENIED = '{"result":"error","msg":"1511"}'


def firmware(version):
    return '{"result":"ok","data":{"softwareVersion":"%s","firmwareVersion":"6.0.0"}}' % version


class Handler(Base):
    def do_GET(self):
        if MODE == "other":
            self.send(200, '{"result":"ok","data":[]}')
        elif self.path == "/api/users/list.json":
            self.send(200, USERS if MODE == "vuln" else DENIED)
        elif self.path == "/api/firmware/get.json":
            if MODE == "version":
                self.send(200, firmware("4.8.2561"))
            elif MODE == "newer":
                self.send(200, firmware("4.9.2701"))
            else:
                self.send(200, DENIED)
        else:
            self.send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
