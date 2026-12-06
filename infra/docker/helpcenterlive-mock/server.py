#!/usr/bin/env python3
# Mock for CVE-2005-3639 — Help Center Live module.php "file" local file inclusion.
#
# Help Center Live 2.0.x module.php renders a module page (osTicket and
# HelpCenter ship active by default) through templates/<tpl>/module.tpl, which
# in 2.0.2 and earlier does
#     include_once(dirname(__FILE__).'/../../..'.addslashes($_GET['file']));
# (dirname(__FILE__) is the Smarty compile/ folder), so "/../../.." sequences
# in "file" reach any readable file, printed as-is in the page. 2.0.3 wraps it
# in  if (!strpos($_GET['file'], '..')) { ... }  — any ".." after the first
# character skips the include. An unknown module prints only
# "This module does not exist" (no template).
#
# HCL_MODE
#   vuln    : 2.0.2 template (include with no check).
#   patched : 2.0.3 template (strpos '..' check).
#   blanket : a tarpit that prints /etc/passwd in every module page — the
#             feed's absent-file control must keep it from being reported.
#   honeypot: prints a fake /etc/passwd for any "file" ENDING in etc/passwd —
#             the control path, which ends with the same file, must keep it
#             from being reported.
#   other   : the vulnerable include, but in a page that is not Help Center
#             Live (no product name) — the feed's product gate must keep it
#             from being reported under this CVE.
# HCL_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# HCL_DIR
#   path of the Help Center Live folder, default "/hcl"; other paths answer 404.
# HCL_MODULES
#   comma list of installed modules, default "osTicket,HelpCenter". Without
#   osTicket the feed must fall back to the HelpCenter module.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("HCL_MODE", "patched")
OS = os.environ.get("HCL_OS", "linux")
DIR = os.environ.get("HCL_DIR", "/hcl")
MODULES = [m for m in os.environ.get("HCL_MODULES", "osTicket,HelpCenter").split(",") if m]
SCRIPT = DIR + "/module.php"
if OS.startswith("windows"):
    COMPILE_DIR = "c:/inetpub/wwwroot" + DIR + "/compile"
else:
    COMPILE_DIR = "/var/www/html" + DIR + "/compile"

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

TITLES = {"osTicket": "osTicket", "HelpCenter": "Help Center"}
PRODUCT = "Help Center Live" if MODE != "other" else "Acme Desk"
VERSION = "2.0.3" if MODE == "patched" else "2.0.2"


def page(module, content):
    return (
        '<?xml version="1.0" encoding="iso-8859-1"?>\n'
        '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" '
        '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">\n'
        '<html xmlns="http://www.w3.org/1999/xhtml">\n<head>\n'
        "<title>%s - Live Support Solution (Powered By %s)</title>\n"
        '<meta http-equiv="Content-Type" content="text/html; charset=iso-8859-1" />\n'
        "</head>\n<body>\n<div id=\"wrapper\">\n<div id=\"page\">\n"
        '<h2 align="center">%s</h2>\n<br /><br />\n'
        "%s"
        "</div>\n</div>\n<div id=\"footer\">\n"
        '  Powered By <a href="http://www.helpcenterlive.com" target="_blank">%s</a> %s'
        "&nbsp;&nbsp;Copyright &copy; UberTec Ltd. All Rights Reserved.</a>\n"
        "</div>\n</body>\n</html>"
    ) % (PRODUCT, PRODUCT, TITLES.get(module, module), content, PRODUCT, VERSION)


def include(file_):
    """include_once(<compile dir>.'/../../..'.$file) — printed content or ""."""
    p = (COMPILE_DIR + "/../../.." + file_).replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        key = "c:" + posixpath.normpath("/" + low[2:].lstrip("/"))
    else:
        key = posixpath.normpath("/" + p.lstrip("/"))
    return FILES.get(key, "")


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
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        module = q.get("module", "")
        if module not in MODULES:
            self._send(200, "This module does not exist")
            return
        file_ = q.get("file", "/modules/%s/index.php" % module)
        if MODE == "blanket":
            content = PASSWD
        elif MODE == "honeypot":
            content = PASSWD if file_.endswith("etc/passwd") else ""
        elif MODE == "patched" and file_.find("..") > 0:
            # 2.0.3: if (!strpos($_GET['file'], '..')) — skipped.
            content = ""
        else:
            content = include(file_)
        self._send(200, page(module, content))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
