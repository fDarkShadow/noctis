#!/usr/bin/env python3
# Mock for CVE-2014-5370 — BlueDragon CFChart servlet directory traversal.
#
# BLUEDRAGON_MODE
#   vuln    : /cfchart.cfchart?<query> maps the query onto the file system without
#             removing "../", so existing files (/etc/passwd) are returned.
#   patched : the traversal is rejected (the chart is "not found").
#   blanket : returns /etc/passwd for every /cfchart.cfchart query — the feed's
#             absent-file control must keep it from being reported.
# BLUEDRAGON_SERVER: Server header, default "BlueDragon Server (7.1.1.17759)".
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("BLUEDRAGON_MODE", "patched")
SERVER = os.environ.get("BLUEDRAGON_SERVER", "BlueDragon Server (7.1.1.17759)")
CHARTDIR = "/opt/bluedragon/work/temp/charts"
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
)
FILES = {"/etc/passwd": PASSWD}


class Handler(BaseHTTPRequestHandler):
    sys_version = ""

    def version_string(self):
        return SERVER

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
        parts = urlsplit(self.path)
        if parts.path != "/cfchart.cfchart":
            self._send(404, "<html><body>Not Found</body></html>")
            return
        query = unquote(parts.query)
        if not query:
            self._send(200, "<html><body>CFChart</body></html>")
            return
        if MODE == "blanket":
            self._send(200, PASSWD, "text/plain")
            return
        if MODE == "vuln":
            target = posixpath.normpath(CHARTDIR + "/" + query)
        else:
            target = CHARTDIR + posixpath.normpath("/" + query)
        content = FILES.get(target)
        if content is None:
            self._send(404, "<html><body>Chart not found</body></html>")
        else:
            self._send(200, content, "application/octet-stream")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
