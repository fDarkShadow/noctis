#!/usr/bin/env python3
"""Joomla with NextGen Editor, My Projects and User Bench, each injectable in its own SQL context.

JOOMLA_SQLI_MODE: vuln | patched (components escape their input) | other (no component) |
quiet (vulnerable versions whose database errors are hidden) | echo (error page repeats the request).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("JOOMLA_SQLI_MODE", "patched")
MANIFESTS = {
    "/administrator/components/com_nge/nge.xml": ("com_nge", "2.1.0", "2.2.0"),
    "/administrator/components/com_myproject/myproject.xml": ("com_myproject", "2.0", "2.1"),
    "/administrator/components/com_userbench/userbench.xml": ("com_userbench", "1.0", "1.1"),
}
XPATH = r"EXTRACTVALUE\(1,CONCAT\(0x7e,0x([0-9a-f]+),(\d+)\*(\d+)\)\)"
CONTEXTS = {
    "com_nge": rf'" (?:AND {XPATH}|PROCEDURE ANALYSE\({XPATH},0\))-- -',
    "com_myproject": rf"(?:VerAyari)?' AND {XPATH} AND ''='",
    "com_userbench": rf"1 AND {XPATH}",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            return self._send(404, "<h1>404 Component not found</h1>")
        if url.path in MANIFESTS:
            com, old, new = MANIFESTS[url.path]
            version = new if MODE in ("patched", "echo") else old
            return self._send(200, f'<extension type="component"><name>{com}</name>'
                                   f"<version>{version}</version></extension>", "text/xml")
        query = parse_qs(url.query)
        com = query.get("option", [""])[0]
        value = query.get("plname" if com == "com_nge" else "userid", [""])[0]
        route = re.match(r"(?:/index\.php)?/component/myproject/(.*)$", url.path)
        if route:
            com, value = "com_myproject", unquote(route[1])
        if com not in CONTEXTS:
            return self._send(200, "<html><body>Joomla</body></html>")
        if MODE == "echo":
            return self._send(500, f"<h1>Error</h1><p>{unquote(self.path)}</p>")
        hit = re.fullmatch(CONTEXTS[com], value)
        if hit and MODE == "vuln":
            marker, a, b = [g for g in hit.groups() if g is not None]
            text = bytes.fromhex(marker).decode() + str(int(a) * int(b))
            return self._send(500, f"<h1>1105 XPATH syntax error: '~{text}'</h1>")
        return self._send(200, "<html><body>Component page</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
