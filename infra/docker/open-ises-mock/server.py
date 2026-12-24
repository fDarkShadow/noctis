#!/usr/bin/env python3
"""The Open ISES Project 3.30A: ajax/download.php reads files/<filename> and sends a literal content type."""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("OPENISES_MODE", "patched")
# "" = the product, "passwd-everywhere" = every file name returns passwd, "other" = another download script.
VARIANT = os.environ.get("OPENISES_VARIANT", "")
WINDOWS = os.environ.get("OPENISES_OS", "") == "windows"
PASSWD = "root:x:0:0:root:/root:/bin/bash\nnobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
APP_DIR = "/var/www/html/files"


def read(name):
    if VARIANT == "passwd-everywhere":
        return PASSWD
    if MODE != "vuln":
        name = posixpath.basename(name)
    path = posixpath.normpath(posixpath.join(APP_DIR, name))
    if path == "/etc/passwd" and not WINDOWS:
        return PASSWD
    if path == "/windows/win.ini" and WINDOWS:
        return WIN_INI
    return (f"<br />\n<b>Warning</b>:  readfile(../files/{name}): failed to open stream: No such file or directory "
            "in <b>/var/www/html/ajax/download.php</b> on line <b>16</b><br />\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ctype, extra=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for name, value in extra:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path != "/ajax/download.php":
            return self._send(404, "Not found", "text/html")
        query = parse_qs(url.query, keep_blank_values=True)
        ctype = "application/octet-stream" if VARIANT == "other" else "{$filetype}"
        self._send(200, read(query.get("filename", [""])[0]), ctype,
                   [("Content-Disposition", 'attachment; filename="";')])


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
