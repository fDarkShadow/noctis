#!/usr/bin/env python3
# Mock for CVE-2015-2067 — Magmi <= 0.7.21 web/ajax_pluginconf.php file read.
#
# MAGMI_MODE
#   vuln    : the "file" parameter is resolved relative to the plugin directory
#             without removing "../", and the file content is returned.
#   patched : the parameter is reduced to its basename and looked up in the
#             plugin directory, so traversal answers 200 with "No configuration for <name>".
#   blanket : prints /etc/passwd on every request (the feed's absent-file control
#             must keep it from being reported).
# MAGMI_OS: linux (default) | windows (only windows/win.ini exists)
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("MAGMI_MODE", "patched")
OS = os.environ.get("MAGMI_OS", "linux")
SCRIPT = "/magmi/web/ajax_pluginconf.php"
PLUGDIR = "/var/www/html/magmi/plugins/utilities/CustomSQLUtility"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
FILES = {"/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}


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
        parts = urlsplit(self.path)
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        f = q.get("file", "")
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE != "vuln":
            self._send(200, "<div>No configuration for %s</div>" % posixpath.basename(f))
            return
        full = posixpath.normpath("/" + (PLUGDIR + "/" + f).lstrip("/"))
        content = FILES.get(full)
        self._send(200, content if content is not None else "<div>Plugin configuration not found</div>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
