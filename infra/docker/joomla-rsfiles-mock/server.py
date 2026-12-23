#!/usr/bin/env python3
"""Joomla! RSFiles cid SQL injection mock (no CVE).

RS_MODE
  vuln      index.php?option=com_rsfiles&view=files&layout=agreement&cid=1/**/aNd/**/1=0/**/uNioN++sElecT+1,CONCAT(0x4e4f43544953,A*B)--+- shows NOCTIS<A*B>
  patched   the cid is cast to an integer, no injected output
  catchall  every path answers the agreement page without a computed value

RS_VERSION (CVE-2026-57827) is the version of the manifest at /administrator/components/com_rsfiles/rsfiles.xml; the default is
1.17.11 in vuln mode and 1.17.12 in patched mode.
"""
import os
import re
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("RS_MODE", "patched")
VERSION = os.environ.get("RS_VERSION", "1.17.11" if MODE == "vuln" else "1.17.12")
UNION = re.compile(r"^1/\*\*/aNd/\*\*/1=0/\*\*/uNioN\s+sElecT\s+1,CONCAT\(0x4e4f43544953,(\d+)\*(\d+)\)-- -$")


def page(name):
    return "<html><body><p>File: %s</p><input value=\"I Agree\"><input value=\"I Disagree\"></body></html>" % name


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
        u = urlsplit(self.path)
        if MODE == "catchall":
            self._send(200, page("report.pdf"))
        elif u.path == "/administrator/components/com_rsfiles/rsfiles.xml":
            self._send(200, '<?xml version="1.0" encoding="utf-8"?><extension type="component" method="upgrade"><name>COM_RSFILES</name><version>%s</version></extension>' % VERSION)
        elif u.path == "/index.php":
            cid = parse_qs(u.query).get("cid", [""])[0]
            m = UNION.match(cid) if MODE == "vuln" else None
            self._send(200, page("NOCTIS%d" % (int(m.group(1)) * int(m.group(2))) if m else "report.pdf"))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
