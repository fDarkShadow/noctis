#!/usr/bin/env python3
# Mock for CVE-2000-0590 — CGI-World Poll It 2.0 (Poll_It_SSI_v2.0.cgi) data_dir
# internal variable override.
#
# Poll It sets its internal variables (data_dir: the folder holding the poll
# data file) to built-in defaults and then overwrites them with any value of
# the same name from the query string (SecurityFocus BID 1431). The script
# opens a data file under data_dir and prints its lines in the poll page; a
# data_dir ending in a NUL byte (%00) cuts off the data file name appended to
# it (Perl before 5.8 passes the string to open() as a C string), so
# data_dir=/etc/passwd%00 opens /etc/passwd and prints it.
# The script's source is not available; the page around the lines is modelled.
#
# POLLIT_MODE
#   vuln    : data_dir from the query overrides the default, NUL byte cuts.
#   patched : data_dir from the query is ignored (fixed script) — the normal
#             poll is shown whatever the request.
#   blanket : a tarpit that prints /etc/passwd on every request to the script —
#             the feed's absent-file control must keep it from being reported.
#   honeypot: prints a fake /etc/passwd for any data_dir ENDING in etc/passwd
#             (whatever comes before it) — the control path, which ends the
#             same way, must keep it from being reported.
# POLLIT_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# POLLIT_DIE
#   "1": the script dies (500 Internal Server Error) when it cannot open its
#   data file, instead of printing an error line in a 200 page.
# POLLIT_DIR
#   folder holding the script, default "/cgi-bin/pollit"; every other path 404s.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("POLLIT_MODE", "patched")
OS = os.environ.get("POLLIT_OS", "linux")
DIR = os.environ.get("POLLIT_DIR", "/cgi-bin/pollit")
DIE = os.environ.get("POLLIT_DIE", "") == "1"
SCRIPT = DIR + "/Poll_It_SSI_v2.0.cgi"
DATA_FILE = "polldata.txt"
DEFAULT_DATA_DIR = "/home/www/pollit/data"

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
)
BOOT_INI = (
    "[boot loader]\r\n"
    "timeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINNT\r\n"
    "[operating systems]\r\n"
)
POLL_DATA = "What is your favourite colour?\nRed|12\nGreen|7\nBlue|21\n"

if OS == "windows":
    FILES = {"/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}
FILES[DEFAULT_DATA_DIR + "/" + DATA_FILE] = POLL_DATA

PAGE_HEAD = (
    "<html>\n<head><title>Poll It</title></head>\n<body>\n"
    "<table border=\"0\" cellpadding=\"2\">\n"
)
PAGE_TAIL = "</table>\n<font size=\"1\">Poll It v2.0 by CGI World</font>\n</body>\n</html>\n"


def render(content):
    rows = "".join("<tr><td>" + line + "</td></tr>\n" for line in content.splitlines())
    return PAGE_HEAD + rows + PAGE_TAIL


def open_data(data_dir):
    """open("$data_dir/polldata.txt") — the content, or None when it fails."""
    path = data_dir + "/" + DATA_FILE
    if "\0" in path:
        path = path.split("\0")[0]  # Perl < 5.8: C string ends at the NUL
    p = path.replace("\\", "/")
    if OS.startswith("windows"):
        p = p.lower()
        if p.startswith("c:"):
            p = p[2:]
    key = posixpath.normpath("/" + p.lstrip("/"))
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
        data_dir = DEFAULT_DATA_DIR
        user_dir = None
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "data_dir":
                user_dir = v
        if MODE == "blanket":
            self._send(200, render(PASSWD))
            return
        if MODE == "honeypot":
            hit = user_dir is not None and user_dir.split("\0")[0].endswith("etc/passwd")
            self._send(200, render(PASSWD if hit else POLL_DATA))
            return
        if MODE == "vuln" and user_dir is not None:
            data_dir = user_dir
        content = open_data(data_dir)
        if content is None and DIE:
            self._send(500, "<html><head><title>500 Internal Server Error</title></head>"
                            "<body><h1>Internal Server Error</h1></body></html>")
            return
        if content is None:
            self._send(200, PAGE_HEAD + "<tr><td>Error: cannot open poll data file</td></tr>\n" + PAGE_TAIL)
            return
        self._send(200, render(content))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
