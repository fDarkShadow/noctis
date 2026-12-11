#!/usr/bin/env python3
"""Dotclear XML-RPC mock (CVE-2014-3781).

DC_MODE  vuln: wp.getPostStatusList accepts an empty password for the existing
         user "admin" (any other user -> Login error);
         patched: every call -> Login error;
         catchall: every call returns the status list (control must reject it).
The blog lives under /dotclear (front page carries the Dotclear footer link).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DC_MODE", "patched")

PAGE = "<html><body><p>Powered by <a href=\"http://dotclear.org/\">Dotclear</a></p></body></html>"
LIST = (
    "<?xml version=\"1.0\"?><methodResponse><params><param><value><array><data>"
    "<value><struct><member><name>draft</name><value><string>Draft</string></value></member></struct></value>"
    "<value><struct><member><name>private</name><value><string>Private</string></value></member></struct></value>"
    "<value><struct><member><name>publish</name><value><string>Published</string></value></member></struct></value>"
    "</data></array></value></param></params></methodResponse>"
)
FAULT = (
    "<?xml version=\"1.0\"?><methodResponse><fault><value><struct>"
    "<member><name>faultCode</name><value><int>-32500</int></value></member>"
    "<member><name>faultString</name><value><string>Login error</string></value></member>"
    "</struct></value></fault></methodResponse>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == "/dotclear/index.php":
            self._send(200, PAGE)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        if self.path != "/dotclear/index.php?xmlrpc/default":
            return self._send(404, "Not found")
        m = re.findall(r"<string>([^<]*)</string>", body)
        user = m[0] if m else ""
        pwd = m[1] if len(m) > 1 else None
        ok = MODE == "catchall" or (MODE == "vuln" and user == "admin" and pwd == "")
        self._send(200, LIST if ok else FAULT, "text/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
