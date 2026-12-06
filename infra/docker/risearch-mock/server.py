#!/usr/bin/env python3
# Mock for CVE-2004-2061 — RiSearch / RiSearch Pro search/show.pl file: URL read.
#
# The real show.pl fetches the page named by "url" (libwww-perl) and prints it
# inside its result page with the search words highlighted. libwww-perl serves
# file: URLs too: the raw file content, an HTML listing for a directory, and
# nothing (undef) for an absent file — then show.pl prints its page without
# content.
#
# RISEARCH_MODE
#   vuln    : any URL scheme is fetched (file: included).
#   patched : only http(s) URLs of the indexed site are shown; anything else
#             gets the "URL is not allowed" page.
#   blanket : a tarpit that prints /etc/passwd on every show.pl request — the
#             feed's absent-file control must keep it from being reported.
#   honeypot: serves a fake /etc/passwd for any url ENDING in etc/passwd
#             (whatever the directories before it) — the control URL, which
#             ends with the same file, must keep it from being reported.
# RISEARCH_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   winnt           : only c:/winnt/win.ini exists.
#   windows-bootini : only c:/boot.ini exists.
# RISEARCH_DIR
#   folder holding search/show.pl, default "/cgi-bin"; every other path answers 404.
# RISEARCH_DIE
#   "1": a failed fetch (absent file) makes the script die — Apache answers
#   500 — instead of printing the page without content. On Windows the feed's
#   /etc/passwd request then gets a 500, and the control too.
import html
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("RISEARCH_MODE", "patched")
OS = os.environ.get("RISEARCH_OS", "linux")
DIR = os.environ.get("RISEARCH_DIR", "/cgi-bin")
DIE = os.environ.get("RISEARCH_DIE", "") == "1"
SCRIPT = DIR + "/search/show.pl"

# Benign canned system files (no real secret; root's field is the shadow "x").
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = (
    "; for 16-bit app support\r\n"
    "[fonts]\r\n"
    "[extensions]\r\n"
    "[mci extensions]\r\n"
    "[files]\r\n"
    "[Mail]\r\n"
    "MAPI=1\r\n"
)
BOOT_INI = (
    "[boot loader]\r\n"
    "timeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINNT\r\n"
    "[operating systems]\r\n"
    "multi(0)disk(0)rdisk(0)partition(1)\\WINNT=\"Microsoft Windows 2000 Server\" /fastdetect\r\n"
)
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "winnt":
    FILES = {"c:/winnt/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"c:/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}

PAGE_HEAD = (
    "<html><head><title>RiSearch - show document</title></head>\n"
    "<body bgcolor=\"#FFFFFF\">\n"
    "<p><small>Search results powered by RiSearch</small></p><hr>\n"
)
PAGE_TAIL = "<hr>\n</body></html>\n"


def file_url(url):
    """libwww-perl file: fetch — content, or None for an absent file."""
    path = url[len("file:"):]
    while path.startswith("//"):
        path = path[1:]
    if OS == "linux":
        key = posixpath.normpath(path)
    else:
        low = path.lower().lstrip("/")
        if len(low) < 2 or low[1] != ":":
            return None
        key = low[:2] + posixpath.normpath("/" + low[2:].lstrip("/"))
    return FILES.get(key)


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
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        url = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "url":
                url = v
        if MODE == "blanket":
            self._send(200, PAGE_HEAD + PASSWD + PAGE_TAIL)
            return
        if MODE == "honeypot":
            body = PASSWD if url.endswith("etc/passwd") else ""
            self._send(200, PAGE_HEAD + body + PAGE_TAIL)
            return
        if MODE != "vuln":
            host = self.headers.get("Host", "")
            if not url.lower().startswith(("http://" + host + "/", "https://" + host + "/")):
                self._send(200, PAGE_HEAD + "<p>This URL is not allowed: "
                           + html.escape(url) + "</p>\n" + PAGE_TAIL)
                return
            self._send(200, PAGE_HEAD + PAGE_TAIL)
            return
        content = file_url(url) if url.lower().startswith("file:") else None
        if content is None and DIE:
            self._send(500, "<html><head><title>500 Internal Server Error</title></head>"
                       "<body><h1>Internal Server Error</h1></body></html>\n")
            return
        self._send(200, PAGE_HEAD + (content or "") + PAGE_TAIL)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
