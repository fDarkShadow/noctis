#!/usr/bin/env python3
"""Elastix vtigercrm graph.php upload + include mock.

The vulnerable graph.php stores the uploaded file and "includes" it: this mock keeps the uploaded bytes in memory
and emulates the only PHP the check sends, echo "NOCTIS".(A*B); (the product is computed here, no code runs).

ELASTIX_UPLOAD_MODE:
  vuln     the upload is stored and the include prints NOCTIS<A*B>
  patched  graph.php refuses the upload (403)
  echo     honeypot: stores the upload and prints its raw source on the include (never the product)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("ELASTIX_UPLOAD_MODE", "patched")
SID = "elastixsession0123456789abcdef"
EXPR = re.compile(rb'echo\s+"NOCTIS"\s*\.\s*\(\s*(\d+)\s*\*\s*(\d+)\s*\)')
FILES = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _has_session(self):
        return "PHPSESSID=" + SID in self.headers.get("Cookie", "")

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/vtigercrm/index.php":
            return self._send(200, "<html><head><title>vtiger CRM</title></head><body>vtiger CRM login</body></html>",
                              {"Set-Cookie": "PHPSESSID=%s; path=/" % SID})
        self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(n)
        raw = self.requestline.split(" ")[1]
        u = urlsplit(raw)
        q = parse_qs(u.query)
        if u.path != "/vtigercrm/graph.php" or not self._has_session():
            return self._send(404, "Not found")
        if q.get("action") == ["savewordtemplate"] and q.get("module") == ["../modules/Settings"]:
            if MODE == "patched":
                return self._send(403, "Forbidden")
            m = re.search(rb'filename="([^"]+)"\r\n.*?\r\n\r\n(.*?)\r\n--', body, re.S)
            if m:
                FILES[m.group(1).decode()] = m.group(2)
            return self._send(200, "ok")
        if q.get("module") == ["../test/upload"] and MODE != "patched":
            name = unquote(raw.split("action=")[1]).rstrip("\x00")
            content = FILES.pop(name, None)
            if content is None:
                return self._send(200, "")
            if MODE == "echo":
                return self._send(200, content)
            m = EXPR.search(content)
            return self._send(200, "NOCTIS%d" % (int(m.group(1)) * int(m.group(2))) if m else "")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
