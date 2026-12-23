#!/usr/bin/env python3
"""Craft CMS vCard plugin mock (CVE-2020-37071). VCARD_MODE: vuln (default key), pretty (only /actions/ URLs),
patched (default key refused), echo (reflects the parameter in a vCard-like page: must stay clean)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("VCARD_MODE", "patched")
TOKEN = "RZjiivM_2_6r3JKXBXxFlCk0zJnrCCHer5vmWbCOle0chslsoIMQluQjREl8YHK4YeHcSWXlT9IAbTNrD9YWY0kNVJAB2H4wb7kfMk0_LBE"
CARD = "BEGIN:VCARD\r\nVERSION:3.0\r\nN;CHARSET=utf-8:noctisvcard;noctisfirst;;;\r\nEND:VCARD\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = self.path
        index = url == "/index.php?p=actions/vcard/default/index&vcard=" + TOKEN
        pretty = url == "/actions/vcard/default/index?vcard=" + TOKEN
        if MODE == "echo":
            self._send(200, "BEGIN:VCARD " + url)
        elif (MODE == "vuln" and (index or pretty)) or (MODE == "pretty" and pretty):
            self._send(200, CARD, "text/x-vcard; charset=utf-8")
        elif index or pretty:
            self._send(500, "Internal Server Error")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
