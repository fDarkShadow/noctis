#!/usr/bin/env python3
# Mock for CVE-2009-3625 — Sahana 0.6.2.2 index.php "mod" local file inclusion.
#
# The real www/index.php (Sahana 0.6.2.2, shn_main_front_controller) does
#     $module = $_REQUEST['mod'];
#     $module_file = $APPROOT.'mod/'.$module.'/main.inc';
#     if (file_exists($module_file)) { include($module_file); }
#     else { include($APPROOT.'mod/home/main.inc'); }
# with no check on "mod" and before any login check. On PHP < 5.3.4
# (magic_quotes_gpc off) a NUL byte cuts the path before "/main.inc", so "../"
# sequences reach any readable file; include() prints a file with no PHP tags
# as-is, at the very start of the reply. With stream=text the controller then
# calls an undefined shn_text_<mod>_default() — a silent fatal error
# (error_reporting(0)) that ends the reply.
#
# SAHANA_MODE
#   vuln    : the code above on PHP < 5.3.4 (NUL byte cuts the path).
#   patched : the same code on PHP >= 5.3.4 (or the upstream fix) — a path
#             holding a NUL byte never exists, the home module is included and
#             the text stream prints nothing.
#   blanket : a tarpit that prints /etc/passwd on every index.php request — the
#             feed's absent-file control must keep it from being reported.
#   honeypot: serves a fake /etc/passwd for any "mod" ENDING in etc/passwd
#             (whatever the directories before it) — the control path, which
#             ends with the same file, must keep it from being reported.
# SAHANA_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists — the feed's boot.ini fallback.
# SAHANA_DIR
#   URL path of Sahana's www folder, default "/sahana"; other paths answer 404.
# SAHANA_FATAL_STATUS
#   HTTP status of a stream=text reply (default 200). 500 models PHP with
#   output_buffering on, where the fatal error still turns the status to 500
#   but the buffered included file is sent.
# SAHANA_INSTALLED
#   "0": no conf/sysconf.inc — index.php runs shn_main_web_installer(): with
#   act=help it includes mod/<mod>/main.inc WITHOUT a file_exists() check,
#   otherwise it shows the setup wizard (same xhtml head as the home page).
# SAHANA_GENERIC
#   "1": the HTML pages carry no Sahana marker (another product with the same
#   index.php?mod= flaw) — the feed's product gate must keep it unreported.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("SAHANA_MODE", "patched")
OS = os.environ.get("SAHANA_OS", "linux")
DIR = os.environ.get("SAHANA_DIR", "/sahana")
FATAL_STATUS = int(os.environ.get("SAHANA_FATAL_STATUS", "200"))
GENERIC = os.environ.get("SAHANA_GENERIC", "") == "1"
INSTALLED = os.environ.get("SAHANA_INSTALLED", "1") != "0"
SCRIPTS = {DIR + "/", DIR + "/index.php"} if DIR else {"/", "/index.php"}
if OS.startswith("windows"):
    APPROOT = "c:/inetpub/wwwroot/sahana/www/../"
else:
    APPROOT = "/usr/share/sahana/www/../"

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
# Module main.inc files are PHP only: including one prints nothing.
MODULES = {"home", "admin", "pref", "dvr", "mpr", "or", "rms", "cr", "ims", "gis"}

if GENERIC:
    HOME = (
        "<!DOCTYPE html>\n<html><head><title>Welcome</title>\n"
        "<link rel=\"stylesheet\" type=\"text/css\" href=\"style.css\" />\n"
        "</head><body><h1>Welcome</h1></body></html>\n"
    )
else:
    HOME = (
        "<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" "
        "\"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd\">\n"
        "<html xmlns=\"http://www.w3.org/1999/xhtml\" lang=\"en\" xml:lang=\"en\">\n"
        "<head>\n"
        "    <title>Sahana FOSS Disaster Management System</title>\n"
        "    <meta http-equiv=\"Content-Type\" content=\"text/html; charset=utf-8\" />\n"
        "    <link rel=\"stylesheet\" media=\"screen, projection\" type=\"text/css\" "
        "href=\"theme/default/sahana.css\" />\n"
        "    <script type=\"text/javascript\" src=\"res/js/libsahana.js\"></script>\n"
        "    <script type=\"text/javascript\" src=\"index.php?stream=text&amp;mod=home&amp;act=help\"></script>\n"
        "</head>\n<body>\n<div id=\"container\"><div id=\"header\"><h1>Sahana</h1></div>\n"
        "<div id=\"content\"><h2>Welcome to Sahana</h2></div></div>\n</body>\n</html>\n"
    )


def lookup(path):
    """file_exists() + include() of an absolute path. Returns the printed
    content ("" for a PHP-only module file) or None."""
    p = path.replace("\\", "/")
    if OS.startswith("windows"):
        low = p.lower()
        if low.startswith("c:"):
            low = low[2:]
        key = "c:" + posixpath.normpath("/" + low.lstrip("/"))
        modbase = "c:/inetpub/wwwroot/sahana/mod/"
    else:
        key = posixpath.normpath("/" + p.lstrip("/"))
        modbase = "/usr/share/sahana/mod/"
    if key.lower().startswith(modbase) and key.lower().endswith("/main.inc"):
        name = key[len(modbase):-len("/main.inc")]
        if name in MODULES:
            return ""
    return FILES.get(key.lower() if OS.startswith("windows") else key)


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
        if parts.path not in SCRIPTS:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        params = dict(parse_qsl(parts.query, keep_blank_values=True))
        mod = params.get("mod") or "home"
        stream = params.get("stream")
        act = params.get("act") or "default"
        if MODE == "blanket":
            self._send(200, PASSWD + HOME)
            return
        if MODE == "honeypot":
            body = PASSWD if mod.split("\0")[0].endswith("etc/passwd") else ""
            self._send(200, body + HOME)
            return
        module_file = APPROOT + "mod/" + mod + "/main.inc"
        if "\0" in module_file:
            if MODE == "vuln":
                # PHP < 5.3.4: the C string ends at the NUL byte.
                module_file = module_file.split("\0")[0]
            else:
                # PHP >= 5.3.4: a path with a NUL byte never exists.
                module_file = None
        if not INSTALLED:
            if act != "help":
                self._send(200, HOME.replace("Welcome to Sahana", "Sahana Web Setup - Step 1"))
                return
            # Installer help branch: include() with no file_exists(); a
            # missing file only raises a silent warning.
            printed = (lookup(module_file) if module_file else None) or ""
            self._send(FATAL_STATUS, printed, "text/html")
            return
        printed = lookup(module_file) if module_file else None
        if printed is None:
            printed = ""  # mod/home/main.inc is included instead
        if stream == "text":
            # shn_text_<mod>_default() does not exist -> silent fatal error.
            self._send(FATAL_STATUS, printed, "text/html")
            return
        self._send(200, printed + HOME)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
