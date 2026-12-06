#!/usr/bin/env python3
"""Sun AnswerBook2 dwhttpd mock (CVE-1999-1417).

dwhttpd answers `Server: dwhttpd/<version> (Inso; sun5)` and, for a file it
cannot open, appends
  http-8888 [<date>] warning: send-file reports: The requested object "<path>" could not be opened!
to its error log, which /ab2/@AdminViewError shows without a login.

Vuln mode passes the requested name through a printf-like formatter: each
`%x` becomes a hex "stack word" (the CVE). Patched mode (Sun patch 110531
and siblings, same dwhttpd/4.1a6 version string) logs the name verbatim.

Env:
  AB2_MODE     vuln | patched
  AB2_VERSION  dwhttpd version (default 4.1a6)
  AB2_SERVER   whole Server value (another product, or the "dwhttp/" spelling)
  AB2_ADMIN    open (default) | closed — closed answers 401 on the admin
               scripts, so the feed has to fall back to the version.
The home page always mentions "dwhttpd/4.1a6" in its body as a decoy: only
the Server header may be read.
"""
import itertools
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("AB2_MODE", "patched") == "vuln"
VERSION = os.environ.get("AB2_VERSION") or "4.1a6"
SERVER = os.environ.get("AB2_SERVER") or ("dwhttpd/%s (Inso; sun5)" % VERSION)
ADMIN_OPEN = os.environ.get("AB2_ADMIN", "open") != "closed"

DOCROOT = "/usr/lib/ab2/data/docs"
LOG = []
_WORDS = itertools.cycle(["ffbefa48", "0", "ff2a1c40", "21f78", "2f757372", "ffbef8a0"])

PAGE = (
    "<HTML><HEAD><TITLE>AnswerBook2: Personal Library</TITLE></HEAD><BODY>"
    "<H1>AnswerBook2</H1><P>Powered by dwhttpd/4.1a6.</P></BODY></HTML>\n"
)


def _fmt(name):
    """vsprintf() with the name as the format: %x reads a stack word."""
    return re.sub(r"%x", lambda _m: next(_WORDS), name)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path
        if path in ("/", "/ab2", "/ab2/"):
            self._send(200, PAGE)
            return
        if path.startswith("/ab2/@Admin"):
            if not ADMIN_OPEN:
                self._send(401, "<HTML><BODY>Authorization required</BODY></HTML>\n")
            elif path.split("?")[0] == "/ab2/@AdminViewError":
                lines = "\n".join(LOG[-200:])
                self._send(200, "<HTML><HEAD><TITLE>Error Log</TITLE></HEAD><BODY><PRE>\n"
                                + lines + "\n</PRE></BODY></HTML>\n")
            else:
                self._send(404, "<HTML><BODY>Not found</BODY></HTML>\n")
            return
        name = DOCROOT + path
        if VULN_MODE:
            name = _fmt(name)
        stamp = time.strftime("%d/%b/%Y:%H:%M:%S +0000", time.gmtime())
        LOG.append('http-8888 [%s] warning: send-file reports: The requested object "%s" could not be opened!'
                   % (stamp, name))
        self._send(404, "<HTML><HEAD><TITLE>Not Found</TITLE></HEAD><BODY>"
                        "The requested object could not be found.</BODY></HTML>\n")

    def do_HEAD(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
