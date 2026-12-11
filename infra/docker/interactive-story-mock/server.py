#!/usr/bin/env python3
# Mock for CVE-2001-0804 — Interactive Story story.pl next= directory traversal.
#
# STORY_MODE
#   vuln     : /cgi-bin/story.pl?next=<x> reads <x>.html under the story directory;
#              the %00 in the value cuts the extension off, ../ climbs to the system
#              file; ?next=about says version 1.3.
#   version  : version 1.3 on ?next=about, but the traversal is rejected (404).
#   patched  : version 1.4, traversal rejected (404).
#   blanket  : prints the same passwd content for every request (catch-all).
#   honeypot : fake win.ini / passwd for any next ending in win.ini / passwd.
# STORY_OS windows serves C:\windows\win.ini instead of /etc/passwd.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("STORY_MODE", "patched")
OS = os.environ.get("STORY_OS", "unix")
ROOT = "/var/www/story/pages"

WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
if OS == "windows":
    FILES = {"/windows/win.ini": WININI, "/winnt/win.ini": WININI}
    BLANKET, TAIL = WININI, "win.ini"
else:
    FILES = {"/etc/passwd": PASSWD}
    BLANKET, TAIL = PASSWD, "passwd"

SCRIPTS = ("/cgi-bin/story.pl", "/story.pl")


def page(body):
    return "<html><body>%s<hr>Story program written by Example</body></html>" % body


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/1.3.20"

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
        if parts.path not in SCRIPTS:
            return self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        if MODE == "blanket":
            return self._send(200, BLANKET, "text/plain")
        nxt = unquote(parse_qs(parts.query, keep_blank_values=True, encoding="latin-1").get("next", [""])[0])
        # parse_qs already percent-decodes once; unquote again is harmless for a plain value
        if MODE == "honeypot" and nxt.split("\x00")[0].endswith(TAIL):
            return self._send(200, BLANKET, "text/plain")
        if nxt == "about":
            ver = "1.3" if MODE in ("vuln", "version") else "1.4"
            return self._send(200, page("This is version %s of the story program" % ver))
        if MODE == "vuln":
            if "\x00" in nxt:
                nxt = nxt.split("\x00", 1)[0]
            else:
                nxt += ".html"
            target = posixpath.normpath(posixpath.join(ROOT, nxt))
            if target in FILES:
                return self._send(200, FILES[target], "text/plain")
        self._send(200, page("Story not found"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
