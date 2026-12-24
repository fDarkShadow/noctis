#!/usr/bin/env python3
"""AudioCodes One Voice Operations Center mock: ipp_params.php.

OVOC_MODE: vuln (name may leave files/ac/), patched (name reduced to its last segment) or
catchall (the default table for every path).
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("OVOC_MODE", "patched")
PAGE = "/ipp/admin/AudioCodes_files/ipp_params.php"
ROWS = "<tr><td>Parameter</td><td>Value</td></tr>\n<tr><td>VoiceMail</td><td>1</td></tr>\n"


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
        url = urlsplit(self.path)
        if MODE != "catchall" and url.path != PAGE:
            self._send(404, "Not found")
            return
        name = parse_qs(url.query).get("name", [""])[0]
        if MODE == "patched":
            name = posixpath.basename(name)
        target = posixpath.normpath("files/ac/" + name + ".csv") if name else "ipp_params.csv"
        rows = ROWS if MODE == "catchall" or target == "ipp_params.csv" else ""
        self._send(200, "<table>\n\n" + rows + "\n</table>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
