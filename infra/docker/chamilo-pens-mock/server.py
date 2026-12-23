#!/usr/bin/env python3
"""Chamilo /plugin/Pens/pens.php mock (CVE-2026-34160).

PENS_MODE: vuln (< 2.0.0-RC.3 handler: empty reply in process mode, receipt sent to any URL),
patched (acknowledges, refuses private callbacks), other (answers 200 and empty to everything).
"""
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("PENS_MODE", "patched")


def pens(error, text):
    return "error=%d\r\nerror-text=%s\r\nversion=1.0.0\r\npens-data=\r\n" % (error, text)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("latin-1")).items()}
        if MODE == "other":
            return self._send(200, "")
        if self.path != "/plugin/Pens/pens.php":
            return self._send(404, "Not found")
        if form.get("command") != "collect":
            return self._send(200, pens(2002, "Unsupported command"))
        if MODE == "vuln" and "process" in form:
            receipt = form.get("receipt", "")
            if receipt.startswith("http://") and "127.0.0.1:1/" not in receipt:
                try:
                    urllib.request.urlopen(receipt, data=b"command=receipt&error=1322", timeout=3).read()
                except OSError:
                    pass
            return self._send(200, "")
        return self._send(200, pens(0, "collect command received and understood"))

    def do_GET(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
