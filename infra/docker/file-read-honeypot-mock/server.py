#!/usr/bin/env python3
"""Catch-all "file read" honeypot — true-negative target for file-read feeds.

Answers EVERY request (any method, any path, any body) with HTTP 200 and the
same body: an /etc/passwd root entry followed by win.ini, system.ini and
boot.ini sections, as tarpits and some honeypots do. A file-read feed that
reports on this server only matched the file's content and never checked that
a request for an absent file comes back without it (the absent-file control).

HONEYPOT_MODE:
  passwd   (default) the body above, for every request.
  amfx     the same file content wrapped in an AMFX acknowledgement, for feeds
           that also require an AMF reply shape around the file.
No real file is ever read — the content is canned.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HONEYPOT_MODE", "passwd")

FILES = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
    "\n; for 16-bit app support\n[fonts]\n[extensions]\n[mci extensions]\n[files]\n[Mail]\nMAPI=1\n"
    "[386Enh]\nwoafont=dosapp.fon\n[drivers]\nwave=mmdrv.dll\n"
    "[boot loader]\ntimeout=30\ndefault=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\n"
    "[operating systems]\n"
)

if MODE == "amfx":
    BODY = (
        '<?xml version="1.0" encoding="utf-8"?>'
        '<amfx ver="3" xmlns="http://www.macromedia.com/2005/amfx"><body targetUri="/1/onResult">'
        '<object type="flex.messaging.messages.AcknowledgeMessage"><traits>'
        "<string>correlationId</string></traits><string>" + FILES + "</string></object></body></amfx>"
    )
else:
    BODY = FILES


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _any(self):
        n = int(self.headers.get("Content-Length") or 0)
        if n:
            self.rfile.read(n)
        body = BODY.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    do_GET = do_POST = do_PUT = do_OPTIONS = do_PROPFIND = _any


if __name__ == "__main__":
    serve(Handler, HTTPServer)
