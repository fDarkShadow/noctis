#!/usr/bin/env python3
# Mock for CVE-2009-1960 — DokuWiki 2009-02-14 config_cascade local file
# inclusion (inc/init.php, reachable with PHP register_globals enabled).
#
# DOKUWIKI_MODE
#   vuln    : <DOKUWIKI_DIR>/doku.php include()s every config_cascade[main]
#             [default][] path that exists (like inc/init.php does when the
#             request pre-fills the global): the file content is printed
#             before the wiki page. A path that does not exist is skipped
#             (file_exists() check) and only the page is returned.
#   patched : 2009-02-14b — $config_cascade is reset before use, so the
#             parameter is ignored and only the page is returned.
#   blanket : a tarpit that prints /etc/passwd on every doku.php request — the
#             feed's absent-file control must keep it from being reported.
# DOKUWIKI_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# DOKUWIKI_DIR
#   install path, default "/dokuwiki" (so the feed's dir loop is exercised);
#   every other path answers 404.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("DOKUWIKI_MODE", "patched")
OS = os.environ.get("DOKUWIKI_OS", "linux")
DIR = os.environ.get("DOKUWIKI_DIR", "/dokuwiki")
PARAM = "config_cascade[main][default][]"

# Benign canned system files (no real secret; root's field is the shadow "x").
PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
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

PAGE = (
    '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN"\n'
    '  "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">\n'
    '<html xmlns="http://www.w3.org/1999/xhtml" xml:lang="en" lang="en" dir="ltr">\n'
    "<head>\n<title>start [DokuWiki]</title>\n"
    '<meta name="generator" content="DokuWiki Release 2009-02-14" />\n'
    "</head>\n<body>\n<div class=\"dokuwiki\">\n"
    "<h1>Welcome to your new DokuWiki</h1>\n"
    "</div>\n</body>\n</html>\n"
)


def lookup(path):
    p = path.replace("\\", "/")
    if p.lower().startswith("c:"):
        p = p.lower()
    else:
        p = "/" + p.lstrip("/")  # the OS collapses a leading "//"
    return FILES.get(p)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != DIR + "/doku.php":
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        if MODE == "blanket":
            self._send(200, PASSWD + PAGE)
            return
        out = ""
        if MODE == "vuln":
            for k, v in parse_qsl(parts.query, keep_blank_values=True):
                if k == PARAM:
                    content = lookup(v)
                    if content is not None:
                        out += content
        self._send(200, out + PAGE)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
