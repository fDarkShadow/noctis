#!/usr/bin/env python3
# Mock for CVE-2001-1138 — Power Up HTML 0.8033beta r.cgi / r.pl FILE read.
#
# Power Up HTML is a Perl CGI that renders the page named by FILE (relative to
# its own directory, e.g. /cgi-bin/powerup/r.cgi?FILE=main.html). The name is
# opened with no check, so "../" sequences read any file the web server user
# can read (Bugtraq 2001-09-07: r.cgi?FILE=../../../../../etc/passwd). The
# original script is no longer downloadable; the reply layout here (the file
# printed as the page body, optionally inside the template's HTML) is a guess
# the feed's regexes are written to tolerate.
#
# POWERUP_MODE
#   vuln    : renders the raw FILE value relative to the script directory.
#   patched : a hardened r.cgi — FILE holding "/", "\" or ".." is refused with
#             an error page (no fixed upstream release exists).
#   blanket : a tarpit that prints /etc/passwd on every r.cgi/r.pl request —
#             the feed's absent-file control must keep it from being reported.
#   honeypot: serves a fake /etc/passwd for any FILE ENDING in etc/passwd —
#             the control path, which ends with the same file, must keep it
#             from being reported.
# POWERUP_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# POWERUP_SCRIPT
#   URL path of the script, default "/cgi-bin/powerup/r.cgi"; every other path
#   answers 404.
# POWERUP_WRAP
#   "1": the page is printed inside <html><body> (the file starts right after
#   the ">"), to exercise the feed's "(?:^|>)" anchor.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("POWERUP_MODE", "patched")
OS = os.environ.get("POWERUP_OS", "linux")
SCRIPT = os.environ.get("POWERUP_SCRIPT", "/cgi-bin/powerup/r.cgi")
WRAP = os.environ.get("POWERUP_WRAP", "") == "1"
if OS.startswith("windows"):
    SCRIPT_DIR = "c:/inetpub" + posixpath.dirname(SCRIPT)
else:
    SCRIPT_DIR = "/usr/lib" + posixpath.dirname(SCRIPT)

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
    "multi(0)disk(0)rdisk(0)partition(1)\\WINNT=\"Windows 2000 Server\" /fastdetect\r\n"
)
MAIN = "<html><body><h1>Welcome</h1><p>Powered by Power Up HTML</p></body></html>\n"
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"c:/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}
FILES[SCRIPT_DIR.lower() + "/main.html" if OS.startswith("windows") else SCRIPT_DIR + "/main.html"] = MAIN


def lookup(path):
    """Resolve FILE the way Perl open() does, relative to the script dir."""
    p = path.replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        if low.startswith("c:"):
            full = low[2:]
        elif low.startswith("/"):
            full = low
        else:
            full = SCRIPT_DIR[2:].lower() + "/" + low
        return FILES.get("c:" + posixpath.normpath("/" + full.lstrip("/")))
    if not p.startswith("/"):
        p = SCRIPT_DIR + "/" + p
    return FILES.get(posixpath.normpath("/" + p.lstrip("/")))


def page(content):
    if WRAP:
        return "<html><head><title>Power Up HTML</title></head><body>" + content + "</body></html>\n"
    return content


ERROR = "<html><body><h2>Power Up HTML error</h2><p>Unable to open page %s</p></body></html>\n"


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
        if MODE == "blanket" and posixpath.basename(parts.path) in ("r.cgi", "r.pl"):
            self._send(200, PASSWD)
            return
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        fname = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "FILE":
                fname = v
        if MODE == "honeypot":
            if fname.replace("\\", "/").endswith("etc/passwd"):
                self._send(200, PASSWD)
            else:
                self._send(200, ERROR % "")
            return
        if MODE != "vuln":
            if "/" in fname or "\\" in fname or ".." in fname:
                self._send(200, "<html><body><h2>Power Up HTML error</h2><p>Invalid page name</p></body></html>\n")
                return
        content = lookup(fname)
        if content is None:
            self._send(200, ERROR % fname.replace("<", "&lt;"))
        else:
            self._send(200, page(content))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
