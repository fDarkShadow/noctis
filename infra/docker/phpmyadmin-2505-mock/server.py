#!/usr/bin/env python3
"""phpMyAdmin 3.x version-disclosure mock (CVE-2011-2505/2506/2507/2508).

Serves the two static pages a phpMyAdmin 3.x release ships and a scanner can read
without logging in, in the real layouts of the upstream tags:
  <base>/Documentation.html  <title>phpMyAdmin X.Y.Z - Documentation</title>
  <base>/README              3.4.x: "Version X" below the heading;
                             3.3.x: "A set of PHP-scripts ..." then "Version X"
Env: PMA_VERSION  version string (vuln image default 3.4.3, patched 3.4.3.1)
     PMA_BASE     install directory ("" = web root)
     PMA_PAGES    doc | readme | both (default both) | none
     PMA_DECOY=1  every other path answers a page that mentions "Version 3.0.0" in
                  the body, to prove the match is scoped to the two files
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VERSION = os.environ.get("PMA_VERSION", "3.4.3.1")
BASE = os.environ.get("PMA_BASE", "").rstrip("/")
PAGES = os.environ.get("PMA_PAGES", "both")
DECOY = os.environ.get("PMA_DECOY", "") == "1"

DOC = ("<!DOCTYPE html>\n<html>\n<head>\n    <meta charset=\"utf-8\" />\n"
       "    <title>phpMyAdmin %s - Documentation</title>\n</head>\n<body>\n"
       "<h1>phpMyAdmin %s Documentation</h1>\n</body></html>\n" % (VERSION, VERSION))
if VERSION.startswith("3.3"):
    README = ("$Id$\n\nphpMyAdmin - Readme\n===================\n\n"
              "  A set of PHP-scripts to manage MySQL over the web.\n\n"
              "  Version %s\n  ----------------\n  http://www.phpmyadmin.net/\n" % VERSION)
else:
    README = ("phpMyAdmin - Readme\n===================\n\nVersion %s\n\n"
              "A set of PHP-scripts to manage MySQL over the web.\n\n"
              "http://www.phpmyadmin.net/\n" % VERSION)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        p = self.path.split("?", 1)[0]
        if p == BASE + "/Documentation.html" and PAGES in ("doc", "both"):
            self._send(200, DOC)
        elif p == BASE + "/README" and PAGES in ("readme", "both"):
            self._send(200, README, "text/plain")
        elif DECOY:
            self._send(200, "<html><body><p>Version 3.0.0 of the guestbook</p>"
                            "<p>phpMyAdmin 3.0.0 - Documentation</p></body></html>")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
