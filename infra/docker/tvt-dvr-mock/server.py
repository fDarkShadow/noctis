#!/usr/bin/env python3
# Mock for CVE-2013-6023 — TVT DVR (TD-2308SS-B and OEM models) "Cross Web
# Server" directory traversal.
#
# The embedded web server of TVT DVR firmware 3.2.0.P-3520A-00 and earlier maps
# the request path onto the flash file system without removing "../"
# segments, so GET /../../../etc/passwd returns /etc/passwd (and
# /mnt/mtd/config/config.dat, with the admin password, the same way).
#
# TVT_MODE
#   vuln    : "../" segments climb out of the web root; any existing file is
#             returned with 200.
#   patched : paths are confined to the web root; a traversal gives 404.
#   blanket : a tarpit that returns /etc/passwd for every request — the feed's
#             absent-file control must keep it from being reported.
# TVT_SERVER
#   Server header value, default "Cross Web Server". Any other value models a
#   web server that is not a TVT DVR (the feed must not test it).
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("TVT_MODE", "patched")
SERVER = os.environ.get("TVT_SERVER", "Cross Web Server")
WEBROOT = "/mnt/mtd/WebSites"

PASSWD = (
    "root:$1$y3G5XwYe$LKmGfzS0EjX4k1yTq3rZ9/:0:0:root:/root:/bin/sh\n"
    "bin:x:1:1:bin:/bin:/sbin/nologin\n"
    "daemon:x:2:2:daemon:/sbin:/sbin/nologin\n"
)
INDEX = (
    "<html><head><title>WEB SERVICE</title></head><body>\r\n"
    "<object id=\"DVRWebClient\" classid=\"clsid:00000000-0000-0000-0000-000000000000\"></object>\r\n"
    "</body></html>\r\n"
)
FILES = {
    "/etc/passwd": PASSWD,
    "/mnt/mtd/config/config.dat": "\x00\x01CFG\x00admin\x00noctis-mock-secret\x00",
    WEBROOT + "/index.htm": INDEX,
}
NOT_FOUND = "<html><body><h1>404 Not Found</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    sys_version = ""

    def version_string(self):
        return SERVER

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(urlsplit(self.path).path)
        if path in ("/", "/index.htm", "/index.html"):
            self._send(200, INDEX)
            return
        if MODE == "blanket":
            self._send(200, PASSWD, "text/plain")
            return
        if MODE == "vuln":
            # Fault: the path is appended to the web root and normalised, so
            # "../" climbs out of it.
            target = posixpath.normpath(WEBROOT + "/" + path)
        else:
            # Fix: "../" is resolved against "/" first, so it can't leave the root.
            target = WEBROOT + posixpath.normpath("/" + path)
        content = FILES.get(target)
        if content is None:
            self._send(404, NOT_FOUND)
        else:
            self._send(200, content, "application/octet-stream")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
