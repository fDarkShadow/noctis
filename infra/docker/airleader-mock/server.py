#!/usr/bin/env python3
"""Airleader Master upload mock (CVE-2026-1358). The "JSP engine" only computes the product in the upload.

AIRLEADER_MODE:
  vuln      /administrator/update.jsp stores the file, /administrator/wars/<name> runs it once
  patched   uploads refused without a session
  static    stores the file but serves its source instead of running it
  other     accepts and runs uploads but is not Airleader (the feed must not upload)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("AIRLEADER_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")

    files = {}

    def do_GET(self):
        if self.path in ("/", "/administrator/") and MODE != "other":
            self._send(200, "<html><title>AIRLEADER Master</title><a href='/administrator'>Administrator</a></html>")
        elif self.path.startswith("/administrator/wars/"):
            name = self.path.rsplit("/", 1)[1]
            src = self.files.get(name)
            if src is None:
                self._send(404, "Not Found")
            elif MODE == "static":
                self._send(200, src, "text/plain")
            else:
                del self.files[name]
                a, b = re.search(r"\((\d+)L \* (\d+)L\)", src).groups()
                self._send(200, "NOCTIS%dZ" % (int(a) * int(b)))
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        body = self._body()
        m = re.search(r'name="datei"; filename="([\w.-]+)"\r\n[^\r]*\r\n\r\n(.*?)\r\n--', body, re.S)
        if self.path != "/administrator/update.jsp" or MODE == "patched" or not m:
            self._send(403, "Forbidden")
        else:
            self.files[m.group(1)] = m.group(2)
            self._send(200, "<html>ok</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
