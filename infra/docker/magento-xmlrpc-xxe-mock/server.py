#!/usr/bin/env python3
"""Magento /api/xmlrpc mock. MAG_MODE: vuln (an external entity in methodName is resolved and echoed in the fault),
patched (entities not resolved), honeypot (the fault always carries a passwd line, whatever the entity reads)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("MAG_MODE", "patched")
FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
    "/windows/win.ini": "; for 16-bit app support\n[fonts]\n[extensions]\n",
}


def fault(text):
    return ("<?xml version=\"1.0\"?>\n<methodResponse><fault><value><struct>"
            "<member><name>faultCode</name><value><int>-32601</int></value></member>"
            "<member><name>faultString</name><value><string>Invalid method name \"%s\".</string></value></member>"
            "</struct></value></fault></methodResponse>" % text).encode()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        u = urlsplit(self.path)
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("latin-1")
        if u.path != "/api/xmlrpc":
            return self._send(404, b"Not found", "text/html")
        m = re.search(r'<!ENTITY\s+xxe\s+SYSTEM\s+"file://([^"]+)"', body)
        if MODE == "honeypot":
            return self._send(200, fault(FILES["/etc/passwd"]))
        if MODE == "vuln" and m:
            return self._send(200, fault(FILES.get(m.group(1), "")))
        self._send(200, fault("&xxe;" if m else ""))

    def do_GET(self):
        self._send(404, b"Not found", "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
