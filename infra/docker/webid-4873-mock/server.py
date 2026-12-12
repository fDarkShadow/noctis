#!/usr/bin/env python3
# Mock for CVE-2010-4873 — WeBid 0.8.5 P1 active_auctions.php lan local file inclusion.
#
# active_auctions.php builds a language file path from the lan request parameter
# (includes/messages.<lan>.inc.php) with no validation; the include is relative to the
# application folder and PHP resolves "../" lexically. On PHP < 5.3.4
# (magic_quotes_gpc off) a NUL byte cuts the path before the suffix, so "../" sequences
# reach any readable file; include() prints a file with no PHP tags as-is. A failed
# include only prints a PHP warning that names the path.
#
# WEBID_MODE
#   vuln    : the code above on PHP < 5.3.4 (NUL byte cuts the path).
#   patched : the same code on PHP >= 5.3.4 — a path holding a NUL byte is refused by
#             include(), so traversal includes nothing (the warning quotes the requested
#             path, never the file content).
#   blanket : a tarpit that prints /etc/passwd on every active_auctions.php request.
#   honeypot: serves a fake /etc/passwd for any lan ENDING in etc/passwd (whatever the
#             directories before it) — the control path must keep it from being reported.
# WEBID_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# WEBID_DIR
#   path of the WeBid folder, default "/WeBid"; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBID_MODE", "patched")
OS = os.environ.get("WEBID_OS", "linux")
DIR = os.environ.get("WEBID_DIR", "/WeBid")
if OS.startswith("windows"):
    APP_DIR = "c:/inetpub/wwwroot" + DIR
else:
    APP_DIR = "/var/www/html" + DIR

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
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS\r\n"
    "[operating systems]\r\n"
    "multi(0)disk(0)rdisk(0)partition(1)\\WINDOWS=\"Windows Server 2003\" /fastdetect\r\n"
)
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"c:/boot.ini": BOOT_INI}
else:
    FILES = {"/etc/passwd": PASSWD}

PAGE_TAIL = (
    "<div id=\"content\"><h1>Welcome</h1></div>\n"
    "<div id=\"footer\">Powered by <a href=\"http://www.webidsupport.com\">WeBid</a> 0.8.5 P1</div>\n"
    "</body>\n</html>\n"
)


def lookup(filename):
    """include() of filename, relative to includes/. Returns the printed
    content or None when the file does not exist."""
    p = filename.replace("\\", "/")
    cwd = APP_DIR + "/includes"
    if OS.startswith("windows"):
        low = p.lower()
        if low.startswith("c:"):
            full = low[2:]
        elif low.startswith("/"):
            full = low
        else:
            full = cwd[2:].lower() + "/" + low
        key = "c:" + posixpath.normpath("/" + full.lstrip("/"))
    else:
        if not p.startswith("/"):
            p = cwd + "/" + p
        key = posixpath.normpath("/" + p.lstrip("/"))
    return FILES.get(key)


def warning(path, script):
    shown = path.replace("&", "&amp;").replace("<", "&lt;")
    return ("<br />\n<b>Warning</b>:  include(" + shown + ") [<a href='function.include'>"
            "function.include</a>]: failed to open stream: No such file or directory in <b>"
            + script + "</b> on line <b>2</b><br />\n")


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
        if parts.path != DIR + "/active_auctions.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        lan = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "lan":
                lan = v
        if MODE == "blanket":
            self._send(200, PASSWD + PAGE_TAIL)
            return
        if MODE == "honeypot":
            body = PASSWD if lan.split("\0")[0].endswith("etc/passwd") else ""
            self._send(200, body + PAGE_TAIL)
            return
        filename = "messages." + lan + ".inc.php"
        script = APP_DIR + "/active_auctions.php"
        if "\0" in filename:
            filename = filename.split("\0")[0]
            content = lookup(filename) if MODE == "vuln" else None
        else:
            content = lookup(filename)
        head = content if content is not None else warning(filename, script)
        self._send(200, head + PAGE_TAIL)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
