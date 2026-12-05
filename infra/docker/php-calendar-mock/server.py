#!/usr/bin/env python3
# Mock for CVE-2009-3702 — PHP-Calendar 1.1 update08.php / update10.php
# configfile local/remote file inclusion.
#
# The real 1.1 scripts (update08.php, update10.php at the install root) do
#     if(file_exists('./config.php')) require_once('./config.php');
#     elseif(file_exists('./config.inc.php')) ...           (update08.php only)
#     elseif(!empty($_GET['configfile'])) {
#         if(file_exists($_GET['configfile'])) require_once($_GET['configfile']);
#         else echo "<p>File not found</p>\n";
#     }
# then print a "Config file (include full path)" form when nothing was loaded,
# or go on reading SQL_* constants and soft_error() out when they are missing.
# A plain text file holds no PHP code, so require_once() just prints it.
# With a config.php present the scripts ignore configfile and run the database
# upgrade (ALTER TABLE) — the feed must never request them then.
#
# PHPCAL_MODE
#   vuln       : 1.1 before configuration (no config.php) — configfile included.
#   patched    : 2.0 — the update scripts were removed (404).
#   configured : 1.1 with a config.php — the scripts would run the upgrade. As a
#                test signal the mock logs UPGRADE-RAN to stderr and answers
#                with the requested file's content too, so a feed that skipped
#                its config.php gate would report a finding (expected: clean).
#   configured-inc : only a config.inc.php — update08.php runs the upgrade
#                (same test signal), update10.php ignores config.inc.php and is
#                still vulnerable (expected: vulnerable through update10.php).
#   hidden-config : like configured, but the web server hides config.php behind
#                a custom 404 page; an absent .php gets the default 404 page.
#   blanket    : a tarpit printing /etc/passwd on every update script request —
#                the feed's absent-file control must keep it from being reported.
# PHPCAL_OS
#   linux (default) : /etc/passwd exists.
#   windows         : only c:/windows/win.ini exists.
#   windows-bootini : only c:/boot.ini exists.
#   basedir         : open_basedir confines PHP to the install dir — only the
#                     COPYING file shipped with PHP-Calendar is readable.
# PHPCAL_DIR
#   install path, default "/php-calendar" (so the feed's dir loop is exercised).
import os
import posixpath
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PHPCAL_MODE", "patched")
OS = os.environ.get("PHPCAL_OS", "linux")
DIR = os.environ.get("PHPCAL_DIR", "/php-calendar")
DOCROOT = "/var/www/html" + DIR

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
COPYING = (
    "\t\t    GNU GENERAL PUBLIC LICENSE\n"
    "\t\t       Version 2, June 1991\n\n"
    " Copyright (C) 1989, 1991 Free Software Foundation, Inc.\n"
)
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
elif OS == "windows-bootini":
    FILES = {"c:/boot.ini": BOOT_INI}
elif OS == "basedir":
    FILES = {DOCROOT + "/COPYING": COPYING}
else:
    FILES = {"/etc/passwd": PASSWD}

SCRIPTS = ("/update08.php", "/update10.php")

FORM = (
    "<form action=\"update.php\" method=\"get\">\n"
    "Config file (include full path): "
    "<input name=\"configfile\" type=\"text\" />\n"
    "<input type=\"submit\" value=\"Update\" />\n"
    "</form>"
)


def soft_error(script, msg):
    return (
        "<html><head><title>Error</title></head>\n"
        "<body><h1>Software Error</h1>\n"
        "<h2>Message:</h2>\n"
        "<pre>%s</pre>\n"
        "<h2>Backtrace</h2>\n<ol>\n"
        "<li>%s%s:58 - soft_error</li>\n"
        "</ol>\n</body></html>\n" % (msg, DOCROOT, script)
    )


def lookup(path):
    p = path.replace("\\", "/")
    if p.lower().startswith("c:"):
        return FILES.get("c:" + posixpath.normpath("/" + p.lower()[2:].lstrip("/")))
    if not p.startswith("/"):
        p = DOCROOT + "/" + p
    return FILES.get(posixpath.normpath("/" + p.lstrip("/")))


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

    def _not_found(self):
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        if MODE != "patched" and path == DIR + "/":
            self._send(200, "<html><head><title>PHP-Calendar</title></head>"
                            "<body><h1>PHP-Calendar</h1></body></html>")
            return
        if path == DIR + "/config.php":
            if MODE == "configured":
                self._send(200, "")  # executed config.php prints nothing
            elif MODE == "hidden-config":
                self._send(404, "<html><body>Access denied</body></html>")
            else:
                self._not_found()
            return
        if path == DIR + "/config.inc.php" and MODE == "configured-inc":
            self._send(200, "")
            return
        script = path[len(DIR):] if path.startswith(DIR + "/") else ""
        if script not in SCRIPTS or MODE == "patched":
            self._not_found()
            return
        configfile = ""
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "configfile":
                configfile = v
        if MODE in ("configured", "hidden-config") or (
                MODE == "configured-inc" and script == "/update08.php"):
            sys.stderr.write("UPGRADE-RAN %s\n" % self.path)
            sys.stderr.flush()
            # Test signal only: leak the requested file so a gate-less feed fails.
            leak = (lookup(configfile) or "") if configfile else ""
            self._send(200, leak + "<p>Your host is: localhost</p>\n<p>Database updated</p>")
            return
        if MODE == "blanket":
            self._send(200, PASSWD + soft_error(script, "No hostname found in your config file"))
            return
        if not configfile:
            self._send(200, "<p>No config file found.</p>\n" + FORM)
            return
        content = lookup(configfile)
        if content is None:
            self._send(200, "<p>File not found</p>\n" + FORM)
            return
        self._send(200, content + soft_error(script, "No hostname found in your config file"))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
