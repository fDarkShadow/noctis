#!/usr/bin/env python3
"""Bofra worm (W32.Bofra / MyDoom.AG) HTTP server mock — CVE-2004-1050.

A Bofra-infected host runs a tiny HTTP server (port 1639 by default) whose
/reactor page carries the Internet Explorer IFRAME `SRC`/`NAME` overflow
exploit (CVE-2004-1050) used to infect visitors.

Modes (BOFRA_MODE):
  vuln        — /reactor serves the exploit page in ASCII (`<IFRAME SRC=file://BBB…`)
  vuln_utf16  — /reactor serves the same page UTF-16LE encoded, no BOM (the
                second marker the OpenVAS NASL looks for)
  vuln_raw    — /reactor answers the ASCII exploit page with NO HTTP header
                (minimal worm server), then closes
  patched     — clean host: /reactor (and `/`) serve a benign page with ordinary <iframe> tags (http/https src, a `file://`
                string in plain text) that must not trigger the feed
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("BOFRA_MODE", "patched")

# Shape of the Bofra exploit page (public analyses of W32.Bofra.A / IFRAME
# overflow PoC): a long `file://` SRC followed by an over-long NAME attribute.
EXPLOIT = (
    "<HTML><BODY>\r\n"
    "<IFRAME SRC=file://" + "B" * 1500 + " NAME=\"" + "C" * 2000
    + "&#3341;&#3341;\"></IFRAME>\r\n"
    "</BODY></HTML>\r\n"
)

BENIGN = (
    "<html><head><title>Intranet</title></head><body>\n"
    "<iframe src=\"https://www.example.org/widget\" name=\"w\"></iframe>\n"
    "<iframe src=\"/reactor-status.html\"></iframe>\n"
    "<p>Shared folder: file://fileserver/share (copy this link)</p>\n"
    "</body></html>\n"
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
        path = self.path.split("?", 1)[0]
        if path == "/reactor" and MODE == "vuln":
            self._send(200, EXPLOIT)
        elif path == "/reactor" and MODE == "vuln_utf16":
            self._send(200, EXPLOIT.encode("utf-16-le"))
        elif path == "/reactor" and MODE == "vuln_raw":
            self.wfile.write(EXPLOIT.encode())
            self.close_connection = True
        elif path in ("/", "/reactor"):
            self._send(200, BENIGN)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
