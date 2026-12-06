#!/usr/bin/env python3
# Mock for BaconMap 1.0 (NMSU Research IT network resource mapper, PHP/MySQL):
#   CVE-2010-4801 — admin/updatelist.php "filepath" arbitrary file read
#   CVE-2010-4800 — doadd.php "type" SQL injection
#
# Real BaconMap 1.0 ("Duroc", SourceForge baconmap1Duroc.zip), neither page
# calls authorize():
#   admin/updatelist.php
#       $filepath = $_REQUEST['filepath'];
#       ... $thisfile = file($filepath);
#       foreach ($thisfile as $line) { $line = trim($line);
#         if (stristr($line, '#')) $beginfile .= ...; else echo $line . "\n"; }
#     inside a <textarea name="filelist">, unescaped — any readable file is
#     printed raw (PHP source included), minus the lines holding a "#".
#   doadd.php
#       $type = $_REQUEST['type'];   (name must be set too)
#       $query = 'INSERT INTO tbl_'.$type.' ('.$names.') VALUES ('.$values.')';
#       mysql_query($query) or die("Could not insert new resource because ".mysql_error());
#
# BACONMAP_MODE
#   vuln    : the code above on MySQL >= 5.1 (EXTRACTVALUE errors are echoed).
#   mysql50 : the code above on MySQL 5.0 (no EXTRACTVALUE: "FUNCTION ... does
#             not exist"; the FLOOR(RAND(0)*2) GROUP BY duplicate-key error
#             carries the computed value instead).
#   patched : a fixed build — updatelist.php only accepts the four list files
#             of includes/, doadd.php only the six resource types.
#   blanket : a tarpit printing the BaconMap login.php source on every
#             updatelist.php request — the feed's absent-file control must
#             keep it from being reported.
# BACONMAP_DIR
#   path of the BaconMap folder, default "/baconmap"; every other path 404s.
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("BACONMAP_MODE", "patched")
DIR = os.environ.get("BACONMAP_DIR", "/baconmap")
APP_DIR = "/var/www/html" + DIR

# Start of the real login.php, as file() + the "#"-filter of updatelist.php print it.
LOGIN_SRC = """<?php
/*
    **THIS NOTICE MUST APPEAR ON ALL PAGES AND VERSIONS OF BACONMAP**

    BaconMap - Resources Defined.
    Copyright 2008 NMSU Research IT, New Mexico State University
    Originally developed by Ed Zenisek, Denis Elkanov, and Abel Sanchez.

    This file is the index page for BaconMap.
    */
  unset($database);
  unset($username);
  unset($password);
  require_once('includes/settings.php');
  require_once('includes/functions.php');
"""
SETTINGS_SRC = """<?php
/*
This file is the settings file for BaconMap.
*/
//-Database Host
$dbhost = 'localhost';
$database = 'baconmap';
$username = 'baconmap';
$password = 'mock-not-a-secret';
"""
ROLES = "# Resource roles\nProduction\nDevelopment\nTest\n"
FILES = {
    APP_DIR + "/login.php": LOGIN_SRC,
    APP_DIR + "/includes/settings.php": SETTINGS_SRC,
    APP_DIR + "/includes/roles.txt": ROLES,
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\n",
}
LISTS = {"roles.txt", "poctypes.txt", "dbtypes.txt", "ostypes.txt"}
TYPES = {"application", "box", "database", "device", "server", "service"}

LOGIN_PAGE = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml">
<head>
\t<title>Bacon Map Login</title>
</head>
<body onLoad="breakout_of_frame()">
<center><h1>Please <span class="blue">Login</span> to BaconMap.</h1></center>
<p class="right"><a href="http://baconmap.nmsu.edu/about.php" target="_blank">About BaconMap and the Development Team</a></p>
</body>
</html>
"""


def error_page(msg):
    return ("<html><head><title>There has been an error</title></head><body>\n"
            "<h2 class=\"header\">There has been an <span class=\"blue\">Error</span></h2>\n"
            + msg + "\n</body></html>\n")


def list_page(filepath, content, warning=""):
    lines = ""
    for line in content.split("\n"):
        line = line.strip()
        if "#" not in line:
            lines += line + "\n"
    return ("<html><head><title>Resource Details for </title></head><body>\n" + warning
            + "<div id=\"boxed\">\n<form name=\"updatelist\" method=\"post\" action=\"updatelist.php\">\n"
            "<textarea cols=\"45\" rows=\"5\" name=\"filelist\" id=\"area\">\n" + lines
            + "</textarea><br />\n<input type=\"hidden\" name=\"filepath\" value=\"" + filepath
            + "\" />\n</form>\n</div>\n</body>\n</html>\n")


XPATH = re.compile(r"extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)", re.I)
FLOOR = re.compile(r"concat\((\d+)\*(\d+),0x3a,floor\(rand\(0\)\*2\)\)", re.I)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _params(self):
        u = urlsplit(self.path)
        params = dict(parse_qsl(u.query, keep_blank_values=True))
        if self.command == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            params.update(parse_qsl(self.rfile.read(n).decode("latin-1"), keep_blank_values=True))
        return u.path, params

    def updatelist(self, p):
        if "filepath" not in p:
            return self._send(200, error_page("Cannot find the filepath specified.  Please try again."))
        fp = p["filepath"]
        if MODE == "blanket":
            return self._send(200, list_page(fp, LOGIN_SRC))
        if MODE == "patched" and (posixpath.basename(fp) not in LISTS or "/" in fp.replace("../includes/", "", 1)):
            return self._send(200, error_page("Cannot find the filepath specified.  Please try again."))
        full = fp if fp.startswith("/") else posixpath.normpath(posixpath.join(APP_DIR + "/admin", fp))
        if full in FILES:
            return self._send(200, list_page(fp, FILES[full]))
        warn = ("<br />\n<b>Warning</b>:  file(" + fp + "): failed to open stream: No such file or directory in <b>"
                + APP_DIR + "/admin/updatelist.php</b> on line <b>97</b><br />\n")
        return self._send(200, list_page(fp, "", warn))

    def doadd(self, p):
        if "type" not in p or "name" not in p:
            return self._send(200, error_page("A type and name could not be found for the resource you are trying to add.\n  Please go back and verify that everything is correct."))
        t = p["type"]
        if MODE in ("patched", "blanket") or t in TYPES:
            if t not in TYPES:
                return self._send(200, error_page("A type and name could not be found for the resource you are trying to add.\n  Please go back and verify that everything is correct."))
            return self._send(302, "", extra={"Location": "includes/success.php?message=Successfully+Added"})
        m = XPATH.search(t)
        if m:
            if MODE == "mysql50":
                return self._send(200, "Could not insert new resource because FUNCTION baconmap.EXTRACTVALUE does not exist")
            return self._send(200, "Could not insert new resource because XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2))))
        m = FLOOR.search(t)
        if m and MODE == "mysql50":
            return self._send(200, "Could not insert new resource because Duplicate entry '%d:1' for key 1" % (int(m.group(1)) * int(m.group(2))))
        table = re.split(r"[^A-Za-z0-9_]", t, 1)[0]
        return self._send(200, "Could not insert new resource because You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near '' at line 1"
                          if table == "dep" else "Could not insert new resource because Table 'baconmap.tbl_%s' doesn't exist" % table)

    def do_GET(self):
        path, p = self._params()
        if path == DIR + "/login.php":
            return self._send(200, LOGIN_PAGE)
        if path == DIR + "/admin/updatelist.php":
            return self.updatelist(p)
        if path == DIR + "/doadd.php":
            return self.doadd(p)
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
