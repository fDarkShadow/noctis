#!/usr/bin/env python3
"""AudioCodes Fax/IVR backup upload script. FAX_MODE: vuln, patched (redirects to the login), echo (every script prints the failure message), other, catchall (every path returns the licence text)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("FAX_MODE", "patched")
MSG = "There was an error uploading the file, please try again!"
LICENSE = "Apache License\nVersion 2.0, January 2004\nhttp://www.apache.org/licenses/\n"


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

    def do_download(self):
        query = parse_qs(urlsplit(self.path).query)
        if MODE == "vuln":
            found = query.get("baseDir") == ["C:\\Apache24\\"] and query.get("f") == ["LICENSE.txt"]
            self._send(200, LICENSE if found else "File not found")
        elif MODE == "patched":
            self.send_response(302)
            self.send_header("Location", "/login.php")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self._send(404, "Not found")

    def do_GET(self):
        if MODE == "catchall":
            self._send(200, LICENSE, "text/plain")
        elif urlsplit(self.path).path == "/AudioCodes_files/download.php" and MODE != "echo":
            self.do_download()
        elif MODE == "echo":
            self._send(200, MSG)
        elif MODE == "vuln" and self.path == "/AudioCodes_files/ajaxBackupUploadFile.php":
            self._send(200, "<br />\n<b>Warning</b>: Undefined array key<br />\n" + MSG)
        elif MODE == "patched" and self.path == "/AudioCodes_files/ajaxBackupUploadFile.php":
            self.send_response(302)
            self.send_header("Location", "/login.php")
            self.send_header("Content-Length", "0")
            self.end_headers()
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
