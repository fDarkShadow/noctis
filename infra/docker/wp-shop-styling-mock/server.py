#!/usr/bin/env python3
# Mock for CVE-2013-0724 — WordPress WP ecommerce Shop Styling 1.7.2,
# includes/generate-pdf.php file inclusion.
#
# The real 1.7.2 script starts with
#     require_once($_GET['dompdf']);
#     $path=$_GET["path"];
#     $pdf = new DOMPDF();
# and is reachable directly. A readable text file named by dompdf is printed,
# then the script dies on the undefined DOMPDF class. With allow_url_include on,
# an http(s):// URL is fetched and its body included (remote code execution).
#
# SHOPSTYLING_MODE
#   vuln    : dompdf is included (relative paths resolve from the plugin's
#             includes/ directory); an existing file is printed, then the fatal
#             error about DOMPDF.
#   patched : 1.8 — dompdf is ignored, the bundled dompdf config is included and
#             a PDF-ish reply comes back without any requested file.
#   blanket : a tarpit printing /etc/passwd on every generate-pdf.php request —
#             the feed's absent-file control must keep it from being reported.
# SHOPSTYLING_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# SHOPSTYLING_URL_INCLUDE
#   on (default) : PHP allow_url_include on — an http(s):// dompdf is fetched
#                  (the OOB callback), its body printed.
#   off          : URLs are refused without any fetch (default PHP config).
# SHOPSTYLING_DIR
#   WordPress install path, default "/wordpress" (so the feed's dir loop is
#   exercised); every other path answers 404.
import os
import posixpath
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SHOPSTYLING_MODE", "patched")
OS = os.environ.get("SHOPSTYLING_OS", "linux")
URL_INCLUDE = os.environ.get("SHOPSTYLING_URL_INCLUDE", "on") == "on"
DIR = os.environ.get("SHOPSTYLING_DIR", "/wordpress")
SCRIPT = DIR + "/wp-content/plugins/wp-ecommerce-shop-styling/includes/generate-pdf.php"
if OS.startswith("windows"):
    INCDIR = "c:/xampp/htdocs" + SCRIPT.rsplit("/", 1)[0]
else:
    INCDIR = "/var/www/html" + SCRIPT.rsplit("/", 1)[0]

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


def lookup(path):
    p = path.replace("\\", "/")
    if not p.lower().startswith("c:") and not p.startswith("/"):
        p = INCDIR + "/" + p  # relative includes resolve from includes/
    if p.lower().startswith("c:"):
        full = "c:" + posixpath.normpath("/" + p[2:].lstrip("/")).lower()
    elif OS.startswith("windows"):
        full = "c:" + posixpath.normpath(p).lower()
    else:
        full = posixpath.normpath(p)
    return FILES.get(full)


def script_path():
    return INCDIR + "/generate-pdf.php"


def include_fail(path):
    return (
        "<br />\n<b>Warning</b>:  require_once(%s): failed to open stream: No such file "
        "or directory in <b>%s</b> on line <b>2</b><br />\n"
        "<br />\n<b>Fatal error</b>:  require_once(): Failed opening required '%s' "
        "(include_path='.:/usr/share/php') in <b>%s</b> on line <b>2</b><br />\n"
        % (path, script_path(), path, script_path())
    )


def url_refused(path):
    return (
        "<br />\n<b>Warning</b>:  require_once(): http:// wrapper is disabled in the server "
        "configuration by allow_url_include=0 in <b>%s</b> on line <b>2</b><br />\n"
        % script_path()
    ) + include_fail(path)


CLASS_FATAL_TMPL = (
    "<br />\n<b>Fatal error</b>:  Class 'DOMPDF' not found in <b>%s</b> "
    "on line <b>6</b><br />\n"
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
        if parts.path != SCRIPT:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        class_fatal = CLASS_FATAL_TMPL % script_path()
        if MODE == "blanket":
            self._send(200, PASSWD + class_fatal)
            return
        if MODE != "vuln":
            # 1.8: dompdf no longer comes from the request.
            self._send(200, "%PDF-1.3\n%noctis mock: empty document\n", "application/pdf")
            return
        dompdf = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "dompdf":
                dompdf = v
        if dompdf.lower().startswith(("http://", "https://")):
            if not URL_INCLUDE:
                self._send(200, url_refused(dompdf))
                return
            try:
                with urllib.request.urlopen(dompdf, timeout=5) as r:
                    body = r.read().decode("utf-8", "replace")
            except Exception:
                self._send(200, include_fail(dompdf))
                return
            self._send(200, body + class_fatal)
            return
        content = lookup(dompdf) if dompdf else None
        if content is None:
            self._send(200, include_fail(dompdf))
        else:
            self._send(200, content + class_fatal)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
