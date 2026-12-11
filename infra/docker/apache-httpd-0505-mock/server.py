#!/usr/bin/env python3
# Mock for CVE-2000-0505 / CVE-2001-0729 — Apache HTTP Server for Win32 (1.3.12 /
# 1.3.20): a request path made of many "/" characters makes the server list the
# document root (mod_dir / mod_autoindex handle the oddly mapped path) instead of
# answering with the index page.
#
# APACHE_MODE
#   vuln      : Apache/1.3.20 (Win32); a path of exactly APACHE_SLASHES slashes
#               lists the root; any other path of >= 2 slashes answers 403
#               Forbidden (the state the original check looks for); "/" gives
#               the index page; a name appended to the slashes gives 404.
#   patched   : Apache/1.3.24 (Win32); slash runs are collapsed and served as "/".
#   rootlist  : like vuln, but "/" already lists the directory (no index page).
#   catchall  : serves the index page on "/" but a listing for every other
#               path, absent names included — the
#               absent-name control must suppress it.
#   status    : slash runs of the vulnerable length answer 404 with a listing-
#               looking body — only a 200 listing is a finding.
# APACHE_SLASHES  number of slashes that triggers the listing (default 38).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("APACHE_MODE", "patched")
SLASHES = int(os.environ.get("APACHE_SLASHES", "38"))
SERVER = "Apache/1.3.24 (Win32)" if MODE == "patched" else "Apache/1.3.20 (Win32)"

LISTING = (
    "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 3.2 Final//EN\">\r\n"
    "<HTML><HEAD><TITLE>Index of /</TITLE></HEAD><BODY>\r\n<H1>Index of /</H1>\r\n"
    "<PRE><A HREF=\"cgi-bin/\">cgi-bin/</A>\r\n<A HREF=\"htdocs/\">htdocs/</A>\r\n"
    "<A HREF=\"conf/\">conf/</A>\r\n</PRE></BODY></HTML>\r\n"
)
INDEX = "<html><head><title>Test Page for Apache Installation</title></head><body>It works</body></html>\r\n"
FORBIDDEN = "<HTML><HEAD><TITLE>403 Forbidden</TITLE></HEAD><BODY><H1>Forbidden</H1>You don't have permission to access this resource.</BODY></HTML>\r\n"
NOT_FOUND = "<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD><BODY><H1>Not Found</H1></BODY></HTML>\r\n"


class Handler(BaseHTTPRequestHandler):
    sys_version = ""
    server_version = SERVER

    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # http.server collapses leading "//" in self.path: use the request line.
        parts = self.requestline.split(" ")
        raw = parts[1] if len(parts) > 1 else "/"
        if MODE == "catchall" and raw != "/":
            return self._send(200, LISTING)
        if raw == "/":
            return self._send(200, LISTING if MODE == "rootlist" else INDEX)
        if raw.strip("/") == "":
            n = len(raw)
            if MODE == "patched":
                return self._send(200, INDEX)
            if n == SLASHES:
                if MODE == "status":
                    return self._send(404, LISTING)
                return self._send(200, LISTING)
            return self._send(403, FORBIDDEN)
        return self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
