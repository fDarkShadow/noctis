#!/usr/bin/env python3
"""IdealBB (Ideal Science ASP bulletin board) mock — default.asp fingerprint for
the CVE-2004-2207 / CVE-2004-2208 / CVE-2004-2209 version checks (IdealBB up to
1.5.3, which prints its version as "Ideal BB Version: 0.1.5.3").

Environment:
  IDEALBB_MODE     vuln (default version 0.1.5.3) | patched (default 0.1.5.4)
  IDEALBB_VERSION  overrides the version printed in the footer
  IDEALBB_DIR      install path ("/idealbb" by default, "" = web root)
  IDEALBB_PAGE     default | custom | decoy
                     default: stock board index — "The Ideal Bulletin Board"
                              title, version footer on its own line
                     custom:  board title changed by the owner, version footer
                              wrapped in a <b> tag
                     decoy:   not IdealBB — a page that names
                              "IdealBB 0.1.5" in plain text, no version footer
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IDEALBB_MODE", "patched")
VERSION = os.environ.get("IDEALBB_VERSION") or ("0.1.5.3" if MODE == "vuln" else "0.1.5.4")
DIR = os.environ.get("IDEALBB_DIR", "/idealbb").rstrip("/")
PAGE = os.environ.get("IDEALBB_PAGE", "default")


def board_page():
    if PAGE == "decoy":
        return ("<html><head><title>Forum software notes</title></head><body>\n"
                "<p>We ran IdealBB 0.1.5 on IIS before moving to phpBB.</p>\n"
                "</body></html>\n")
    title = "Rossi Owners Club Forum" if PAGE == "custom" else "The Ideal Bulletin Board"
    foot = ("Powered by Ideal BB Version: <b>%s</b>" % VERSION if PAGE == "custom"
            else "Ideal BB Version: %s" % VERSION)
    return ("<html>\n<head>\n<title>%s</title>\n</head>\n<body>\n"
            "<table width=\"100%%\"><tr><td><a href=\"default.asp\">Forums</a></td></tr>\n"
            "<tr><td>General Discussion</td><td>12</td></tr></table>\n"
            "<div class=\"footer\">\n%s<br>\n"
            "&copy; Ideal Science, Inc.\n</div>\n</body>\n</html>\n" % (title, foot))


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
        path = self.path.split("?", 1)[0]
        if path in (DIR + "/default.asp", DIR + "/"):
            self._send(200, board_page())
        else:
            self._send(404, "<html><body><h1>The page cannot be found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
