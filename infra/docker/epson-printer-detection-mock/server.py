#!/usr/bin/env python3
"""Epson network printer web interface detection mock (no CVE).

GET /PRESENTATION/HTML/TOP/PRTINFO.HTML, /PRESENTATION/ADVANCED/INFO_PRTINFO/TOP

EPSONDET_MODE
  vuln     the model page names an EPSON printer, the advanced page shows a firmware row
  patched  none of the pages is served (404)
  echo     every path returns the model page (control must suppress it)
  partial  200 pages without the EPSON word or the rows (FP guard)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("EPSONDET_MODE", "patched")
PAGES = {
    "/PRESENTATION/HTML/TOP/PRTINFO.HTML": "<html><head><title>EPSON WF-3620 Series</title></head><body><TABLE><TR><TD><B>Model Name</B></TD><TD>WF-3620 Series&nbsp;</TD></TR></TABLE></body></html>",
    "/PRESENTATION/ADVANCED/INFO_PRTINFO/TOP": "<html><head><title>EPSON</title></head><body><TR><TD>Firmware</TD><TD>JP25I6</TD></TR></body></html>",
}
PARTIAL = "<html><head><title>Printer</title></head><body>Welcome</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "echo":
            return self._send(200, PAGES["/PRESENTATION/HTML/TOP/PRTINFO.HTML"])
        if path in PAGES:
            if MODE == "vuln":
                return self._send(200, PAGES[path])
            if MODE == "partial":
                return self._send(200, PARTIAL)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
