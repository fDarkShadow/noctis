#!/usr/bin/env python3
"""MedDream PACS Premium sendOruReport.php (CVE-2025-44000), shape from TALOS-2025-2270.

MEDDREAM_MODE: vuln | patched (uid encoded) | catchall (repeats every request) | other (same tag, other message).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MEDDREAM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        uid = parse_qs(url.query).get("uid", [""])[0]
        if MODE == "catchall":
            self._send(200, f"<html><body>{unquote(self.path)}</body></html>")
        elif url.path != "/Pacs/sendOruReport.php":
            self._send(404, "Not Found")
        elif MODE == "other":
            self._send(200, f"<h2>Unknown study: <u>{uid}</u></h2>")
        else:
            if MODE != "vuln":
                uid = html.escape(uid)
            self._send(200, "<h2><font color=red>Failed to build HL7 ORU Report message for Dicom study: "
                       f"<u>{uid}</u></font></h2>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
