#!/usr/bin/env python3
"""Mock of Feng Office ck_upload_handler.php (CVE-2026-36669).

FENG_MODE  vuln     the handler takes any file; a name too long to store raises a PHP warning and the
                    CKEditor callback still returns the upload address
           patched  anonymous requests get an empty address and an error message
           echo     a page that reflects the request body
           html     every request gets the same ordinary page
FENG_DIR   directory the application lives under (default "")
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("FENG_MODE", "patched")
DIR = os.environ.get("FENG_DIR", "")


def script(url, err):
    return ('<script type="text/javascript">window.parent.CKEDITOR.tools.callFunction(7, '
            f"'{url}', '{err}');</script>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(200, "<html>Feng Office</html>")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        if MODE == "echo":
            return self._send(200, body)
        if MODE == "html":
            return self._send(200, "<html>Feng Office</html>")
        if self.path.split("?", 1)[0] != DIR + "/ck_upload_handler.php":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(200, script("", "You are not allowed to upload files"))
        m = re.search(r'name="imagefile"; filename="([^"]*)"', body)
        if not m:
            return self._send(200, "")
        name = "123456789" + re.sub(r"[^a-zA-Z0-9.]", "_", m.group(1))
        warning = ""
        if len(name) > 255:
            warning = f"<br />\n<b>Warning</b>:  copy(/var/www/html/tmp/{name}): Failed to open stream: File name too long<br />\n"
        self._send(200, warning + script(f"http://localhost/tmp/{name}", ""))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
