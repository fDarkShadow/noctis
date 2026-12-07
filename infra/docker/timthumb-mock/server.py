#!/usr/bin/env python3
"""Binary Moon TimThumb < 2.8.14 webshot command-injection RCE mock — CVE-2014-4663.

Emulates a WordPress theme/plugin bundling its own copy of timthumb.php. Real
installs scattered the script across dozens of theme/plugin directories, so
this mock answers at ANY request path ending in "/timthumb.php" (or the bare
"/timthumb.php"), matching the feed's candidate-path probe regardless of which
one it tries.

vuln mode (TIMTHUMB_MODE=vuln, emulating 2.8.13): the webshot feature's `src`
value is filtered for most shell metacharacters before being embedded in a
double-quoted shell command, but `$`, `(` and `)` pass through un-filtered
(TimThumb security advisory, June 2014) — so a `$(...)` command-substitution
segment still runs. This mock recognises exactly the two command shapes the
real exploit (and this feed) use:
  * `$(cp$IFS./timthumb.php$IFS./<name>.php)` — "copies" the script to <name>.php
    in the same directory; a later GET to that path then answers like a live
    TimThumb instance (HTTP 400, its own no-image error page).
  * `$(rm$IFS./<name>.php)` — removes that copy again.
Any other webshot request (or one with a different src) gets the generic
"invalid URL" error, same as the real script.

patched mode (2.8.14): the filter also strips `$`, `(` and `)`, so neither
command shape is ever recognised — every webshot request answers the generic
error and no file is ever created.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

VULN_MODE = os.environ.get("TIMTHUMB_MODE", "patched") == "vuln"
VERSION = "2.8.13" if VULN_MODE else "2.8.14"

# Paths "created" by a successful webshot cp command (vuln mode only).
_copies = set()

CP_RE = re.compile(r"^http://localhost/\$\(cp\$IFS\./timthumb\.php\$IFS\./([A-Za-z0-9]+\.php)\)$")
RM_RE = re.compile(r"^http://localhost/\$\(rm\$IFS\./([A-Za-z0-9]+\.php)\)$")

NO_IMAGE_PAGE = (
    "<html><head><title>TimThumb error</title></head><body>"
    "<p>No image specified</p>"
    f"<br />TimThumb version : {VERSION}</pre>"
    "</body></html>"
)

WEBSHOT_ERROR_PAGE = (
    "<html><head><title>TimThumb error</title></head><body>"
    "<p>A TimThumb error has occurred</p>"
    "<p>The following error(s) occurred:</p>"
    "<p>Invalid URL supplied.</p>"
    "<p>Query String : webshot=1&amp;src=(see request)</p>"
    "</body></html>"
)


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
        path = parts.path
        qs = parse_qs(parts.query, keep_blank_values=True)

        if path in _copies:
            # The copy answers as its own instance, but with 400 (the public
            # advisory's confirmation step observes the copy's own cache
            # directory handling as not-quite-identical to the original).
            self._send(400, NO_IMAGE_PAGE)
            return

        if not (path == "/timthumb.php" or path.endswith("/timthumb.php")):
            self._send(404, "Not Found")
            return

        if qs.get("webshot", [""])[0] == "1":
            src = qs.get("src", [""])[0]
            if VULN_MODE:
                m = CP_RE.match(src)
                if m:
                    directory = path.rsplit("/", 1)[0] + "/"
                    _copies.add(directory + m.group(1))
                    self._send(200, WEBSHOT_ERROR_PAGE)
                    return
                m = RM_RE.match(src)
                if m:
                    directory = path.rsplit("/", 1)[0] + "/"
                    _copies.discard(directory + m.group(1))
                    self._send(200, WEBSHOT_ERROR_PAGE)
                    return
            self._send(200, WEBSHOT_ERROR_PAGE)
            return

        self._send(200, NO_IMAGE_PAGE)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
