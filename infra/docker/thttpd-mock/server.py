#!/usr/bin/env python3
# Mock for CVE-2000-0900 — thttpd ssi CGI directory traversal.
#
# thttpd 2.19 and earlier install the "ssi" server-side-includes CGI in
# <web root>/cgi-bin/ssi. It opens PATH_TRANSLATED (web root + PATH_INFO) and
# prints the file (with a text/html Content-type). Hex-encoded "../"
# (%2e%2e/) in the PATH_INFO was not removed, so
#     GET /cgi-bin/ssi//%2e%2e/%2e%2e/.../etc/passwd
# returned /etc/passwd. 2.20 collapses "../" and ssi rejects it.
#
# THTTPD_MODE
#   vuln    : thttpd 2.19 — the decoded PATH_INFO climbs out of the web root.
#   patched : thttpd 2.20 — "../" is resolved against "/" first, so the file
#             is looked up under the web root and ssi answers "not found".
#   blanket : a tarpit that returns /etc/passwd for every request but / —
#             the feed's absent-file control must keep it from being reported.
# THTTPD_SSI_DIR
#   Directory ssi lives in, default "/cgi-bin" (make install). "" puts it in
#   the web root (the location the original check requested).
# THTTPD_SERVER
#   Server header value, default "thttpd/2.19 19oct00" (vuln/blanket) or
#   "thttpd/2.20 27sep2001" (patched). Any value without "thttpd" models a
#   web server that is not thttpd (the feed must not test it).
import os
import posixpath
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("THTTPD_MODE", "patched")
SSI_DIR = os.environ.get("THTTPD_SSI_DIR", "/cgi-bin")
SERVER = os.environ.get(
    "THTTPD_SERVER",
    "thttpd/2.20 27sep2001" if MODE == "patched" else "thttpd/2.19 19oct00",
)
WEBROOT = "/usr/local/www/data"

PASSWD = (
    "root:x:0:0:root:/root:/bin/sh\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
)
INDEX = "<HTML><HEAD><TITLE>thttpd</TITLE></HEAD><BODY>It works.</BODY></HTML>\n"
FILES = {
    "/etc/passwd": PASSWD,
    WEBROOT + "/index.html": INDEX,
}
NOT_FOUND = (
    "<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD>\n"
    "<BODY><H2>404 Not Found</H2>\nThe requested URL was not found on this server.\n"
    "</BODY></HTML>\n"
)


def ssi_not_found(filename):
    # ssi's not_found(): printed by the CGI itself, so thttpd sends 200.
    return (
        "<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD>\n"
        "<BODY><H2>404 Not Found</H2>\n"
        "The requested filename '%s' was not found.\n</BODY></HTML>\n" % escape(filename)
    )


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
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
        # Route on the raw path: http.server keeps it undecoded.
        raw = urlsplit(self.path).path
        if raw in ("/", "/index.html"):
            self._send(200, INDEX)
            return
        if MODE == "blanket":
            self._send(200, PASSWD, "text/plain")
            return
        script = SSI_DIR + "/ssi"
        if raw == script or raw.startswith(script + "/"):
            path_info = unquote(raw[len(script):])
            if MODE == "vuln":
                # Fault: PATH_TRANSLATED = web root + decoded PATH_INFO, and
                # the %2e%2e segments climb out of the web root.
                translated = posixpath.normpath(WEBROOT + "/" + path_info)
            else:
                # Fix: "../" is collapsed against "/" first.
                translated = WEBROOT + posixpath.normpath("/" + path_info)
            content = FILES.get(translated)
            if content is None:
                self._send(200, ssi_not_found(translated))
            else:
                self._send(200, content)
            return
        self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
