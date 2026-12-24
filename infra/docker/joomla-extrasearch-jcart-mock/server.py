#!/usr/bin/env python3
"""Joomla Extra Search (establename) and jCart for OpenCart (product_id) SQL injection mock.

JSQL_MODE
  vuln      an extractvalue() expression in the parameter is "evaluated": the MySQL XPATH error quotes its value;
            the manifests announce the affected releases
  patched   the parameter is cast/escaped (normal page); the manifests announce later releases
  version   no error is shown but the manifests announce the affected releases (version branch)
  reflect   every page echoes the decoded query string (must stay clean)
  xpath     a fixed, unrelated XPATH error that echoes the request; later releases (must stay clean)
  other     not Joomla: 404 everywhere
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("JSQL_MODE", "patched")
MANIFESTS = {
    "com_extrasearch": ("extrasearch", "Extra Search", "2.2.8", "2.3.0"),
    "com_jcart": ("jcart", "jCart for OpenCart", "2.0", "2.1"),
}

class Handler(BaseHTTPRequestHandler):
    server_version = "Apache"
    sys_version = ""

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
        parts = urlsplit(self.path)
        q = parse_qs(parts.query)
        path = parts.path
        if MODE == "other":
            return self._send(404, "Not found")
        if MODE == "xpath" and path == "/index.php":
            return self._send(500, "XPATH syntax error: '~1~' " + unquote(parts.query))
        if MODE == "reflect":
            return self._send(200, "<html>" + unquote(parts.query) + "</html>")
        for com, (xml, name, bad, good) in MANIFESTS.items():
            if path == f"/administrator/components/{com}/{xml}.xml":
                ver = good if MODE in ("patched", "xpath") else bad
                return self._send(200, f'<?xml version="1.0"?><extension type="component" version="3.0"><name>{name}</name><version>{ver}</version></extension>', "text/xml")
        if path == "/index.php":
            opt = q.get("option", [""])[0]
            param = {"com_extrasearch": "establename", "com_jcart": "product_id"}.get(opt)
            if param:
                value = q.get(param, [""])[0]
                m = re.search(r"extractvalue\(1,concat\(0x7e,(\d+)\*(\d+),0x7e\)\)", value)
                # Extra Search quotes its value, jCart takes a number.
                fits = value.startswith("1' AND ") if opt == "com_extrasearch" else value.startswith("1 AND ")
                if MODE == "vuln" and m and fits:
                    return self._send(500, f"<h1>Error</h1>XPATH syntax error: '~{int(m.group(1)) * int(m.group(2))}~'")
                return self._send(200, "<html><body>No results</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
