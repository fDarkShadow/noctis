#!/usr/bin/env python3
"""AudioCodes Fax/IVR backup upload script. FAX_MODE: vuln, patched (redirects to the login), echo (every script prints the failure message), other."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FAX_MODE", "patched")
MSG = "There was an error uploading the file, please try again!"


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
        if MODE == "echo":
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
