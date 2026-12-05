#!/usr/bin/env python3
# Mock for CVE-2013-2097 — ZPanel <= 10.1.0 pChart2 examples arbitrary file read.
#
# ZPanel ships the pChart 2 library with its examples directory. The first
# lines of etc/lib/pChart2/examples/index.php are
#     if (isset($_GET["Action"])) { $Script = $_GET["Script"]; highlight_file($Script); exit(); }
# so any unauthenticated visitor gets the syntax-highlighted source of any
# file PHP can read, e.g. ../../../../cnf/db.php (the panel's MySQL root
# account).
#
# ZPANEL_MODE
#   vuln    : the examples page highlights the requested file (PHP 5/7 style
#             output: <code>, &nbsp; and <br />); a missing file gives
#             PHP's highlight_file() warnings.
#   patched : the examples directory is removed — 404.
#   blanket : a tarpit that answers the database file for every Script value —
#             the feed's absent-file control must keep it from being reported.
# ZPANEL_DIR
#   panel install path, default "" (web root); every other path answers 404.
import html
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ZPANEL_MODE", "patched")
DIR = os.environ.get("ZPANEL_DIR", "")
EXAMPLES = DIR + "/etc/lib/pChart2/examples"
DOCROOT = "/etc/zpanel/panel"

# Canned cnf/db.php as shipped, with a dummy password (no real secret).
DB_PHP = [
    ("0000BB", "<?php\n\n"),
    ("FF8000", "/**\n * Database configuration file.\n * @package zpanelx\n"
               " * @subpackage core -> config\n */\n"),
    ("0000BB", "$host "), ("007700", "= "), ("DD0000", "'localhost'"), ("007700", ";\n"),
    ("0000BB", "$dbname "), ("007700", "= "), ("DD0000", "'zpanel_core'"), ("007700", ";\n"),
    ("0000BB", "$user "), ("007700", "= "), ("DD0000", "'root'"), ("007700", ";\n"),
    ("0000BB", "$pass "), ("007700", "= "), ("DD0000", "'noctis-dummy-pw'"), ("007700", ";\n"),
]
FILES = {DOCROOT + "/cnf/db.php": DB_PHP}


def highlight(tokens):
    """PHP 5/7 highlight_file() markup."""
    out = '<code><span style="color: #000000">\n'
    for color, text in tokens:
        t = html.escape(text, quote=False).replace(" ", "&nbsp;").replace("\n", "<br />")
        out += '<span style="color: #%s">%s</span>' % (color, t)
    return out + "\n</span>\n</code>"


def warning(script):
    where = DOCROOT + "/etc/lib/pChart2/examples/index.php"
    return (
        "<br />\n<b>Warning</b>:  highlight_file(%s): failed to open stream: No such file "
        "or directory in <b>%s</b> on line <b>3</b><br />\n"
        "<br />\n<b>Warning</b>:  highlight_file(): Failed opening '%s' for highlighting in "
        "<b>%s</b> on line <b>3</b><br />\n" % (script, where, script, where)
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
        if MODE == "patched" or parts.path not in (EXAMPLES + "/", EXAMPLES + "/index.php"):
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        q = dict(parse_qsl(parts.query, keep_blank_values=True))
        if "Action" not in q:
            self._send(200, "<html><head><title>pChart 2.x - examples rendering</title></head></html>")
            return
        if MODE == "blanket":
            self._send(200, highlight(DB_PHP))
            return
        script = q.get("Script", "")
        p = script if script.startswith("/") else DOCROOT + "/etc/lib/pChart2/examples/" + script
        tokens = FILES.get(posixpath.normpath(p))
        self._send(200, highlight(tokens) if tokens else warning(html.escape(script)))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
