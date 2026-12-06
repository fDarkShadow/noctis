#!/usr/bin/env python3
# Mock for CVE-2006-0899 — 4Images <= 1.7.1 index.php "template" directory traversal.
#
# 4Images index.php reads a "template" parameter and, when the file
#     TEMPLATE_PATH . "/" . $template . ".html"     (TEMPLATE_PATH = ./templates/default)
# exists, uses it as the page template: includes/template.php reads it with
# file(), turns {vars} into PHP and eval()s the result, so a file with no {var}
# and no PHP tag is printed as-is. 1.7.1 and earlier take the value as given
# (only stripslashes(), so magic_quotes_gpc does not matter); a NUL byte (%00)
# cuts off ".html" on PHP < 5.3.4 and "../" sequences reach any readable file.
# 1.7.2 and later pass the value through get_basefile() (basename only).
# A template that does not exist falls back to the normal home page.
#
# FOURIMAGES_MODE
#   vuln    : 1.7.1 code on PHP < 5.3.4 (NUL byte cuts the path).
#   patched : get_basefile(): directories are dropped, so ../ never leaves the
#             template folder and the home page comes back.
#   blanket : a tarpit that prints /etc/passwd on every index.php request —
#             the feed's absent-file control must keep it from being reported.
#   honeypot: serves a fake /etc/passwd for any template ENDING in etc/passwd —
#             the control path, which ends with the same file, must keep it
#             from being reported.
# FOURIMAGES_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# FOURIMAGES_DIR
#   path of the 4Images folder, default "/4images"; every other path answers 404.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("FOURIMAGES_MODE", "patched")
OS = os.environ.get("FOURIMAGES_OS", "linux")
DIR = os.environ.get("FOURIMAGES_DIR", "/4images")
SCRIPT = DIR + "/index.php"
if OS.startswith("windows"):
    APP_DIR = "c:/inetpub/wwwroot" + DIR
else:
    APP_DIR = "/var/www/html" + DIR
TEMPLATE_DIR = APP_DIR + "/templates/default"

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

# Real templates of the default theme (abridged), so template=search etc. work.
TEMPLATES = {
    "home": "<div class=\"content\">Welcome to 4images</div>",
    "search": "<form method=\"post\" action=\"search.php\">Search</form>",
}
for name, body in list(TEMPLATES.items()):
    FILES[(TEMPLATE_DIR + "/" + name + ".html").lower()] = body

HOME = (
    "<!DOCTYPE HTML PUBLIC \"-//W3C//DTD HTML 4.01 Transitional//EN\">\n"
    "<html dir=\"ltr\">\n<head>\n<title>4images - Image Gallery Management System</title>\n"
    "</head>\n<body>\n<div class=\"content\">Welcome to 4images</div>\n"
    "<p>Powered by 4images 1.7.1 Copyright &copy; 2002-2005 4homepages.de</p>\n"
    "</body>\n</html>\n"
)


def lookup(path):
    """file_exists()/file() of a path relative to the template folder."""
    p = path.replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        if low.startswith("c:"):
            full = low[2:]
        elif low.startswith("/"):
            full = low
        else:
            full = TEMPLATE_DIR[2:].lower() + "/" + low
        key = "c:" + posixpath.normpath("/" + full.lstrip("/"))
    else:
        if not p.startswith("/"):
            p = TEMPLATE_DIR + "/" + p
        key = posixpath.normpath("/" + p.lstrip("/"))
    return FILES.get(key) if key in FILES else FILES.get(key.lower())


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
        if parts.path not in (SCRIPT, DIR + "/"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        template = None
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "template":
                template = v
        if MODE == "blanket":
            self._send(200, PASSWD)
            return
        if MODE == "honeypot":
            if template is not None and template.split("\0")[0].endswith("etc/passwd"):
                self._send(200, PASSWD)
            else:
                self._send(200, HOME)
            return
        if template is None:
            self._send(200, HOME)
            return
        if MODE == "vuln":
            # PHP < 5.3.4: the C string ends at the NUL byte.
            path = (template + ".html").split("\0")[0]
        else:
            # get_basefile(): only the file name is kept; a NUL byte never
            # names an existing file on PHP >= 5.3.4 either.
            base = template.replace("\\", "/").split("/")[-1]
            path = None if "\0" in base else base + ".html"
        content = lookup(path) if path else None
        if content is None:
            self._send(200, HOME)
        else:
            # parse_template(): the template replaces the whole page.
            self._send(200, content)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
