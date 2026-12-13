#!/usr/bin/env python3
# Mock for ZoneMinder (CVE-2017-5595) — index.php?view=file arbitrary file read.
#
# The real web/views/file.php (1.30.0) does
#     readfile( ZM_DIR_EVENTS.'/'.$_REQUEST['path'] );
# with no filtering. Served under /zm (the usual install location).
#
# ZM_MODE
#   vuln    : the path is resolved under the events dir with "../" honoured.
#   patched : the file view only serves paths that stay below the events dir.
#   blanket : answers every file view with /etc/passwd (tarpit) — the feed's
#             absent-file control must keep it from being reported.
#   (CVE-2016-10140) vuln additionally serves an Apache-style index of /zm/events/;
#   echo    : answers every path under /zm and / with an "Index of <path>" page.
#   auth    : vulnerable code but authentication is on — anonymous requests get
#             the login page.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ZM_MODE", "patched")
EVENTS = "/var/cache/zoneminder/events"
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
FILES = {"/etc/passwd": PASSWD}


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
        u = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<html><head><title>Index of %s</title></head></html>" % u.path)
        if u.path == "/zm/events/":
            if MODE == "vuln":
                return self._send(
                    200,
                    "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\n"
                    "<html><head><title>Index of /zm/events</title></head><body>\n"
                    "<h1>Index of /zm/events</h1>\n<ul><li><a href=\"1/\">1/</a></li></ul></body></html>",
                )
            return self._send(404, "Not found")
        if u.path != "/zm/index.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query)
        if q.get("view", [""])[0] != "file":
            return self._send(200, "<html><title>ZoneMinder</title></html>")
        if MODE == "auth":
            return self._send(200, "<html><title>ZoneMinder Login</title></html>")
        path = q.get("path", [""])[0]
        if MODE == "blanket":
            return self._send(200, PASSWD, "text/plain")
        full = posixpath.normpath(EVENTS + "/" + path)
        if MODE == "patched" and not full.startswith(EVENTS + "/"):
            return self._send(200, "")
        # readfile() of a missing file: PHP warning in a 200 reply
        body = FILES.get(full)
        if body is None:
            body = "<b>Warning</b>: readfile(): failed to open stream: No such file"
        self._send(200, body, "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
