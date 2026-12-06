#!/usr/bin/env python3
# Mock for PhpWebGallery 1.3.4 admin/include/isadmin.inc.php (CVE-2008-4591
# reflected XSS, CVE-2008-4702 user[language] file inclusion).
#
# Emulates the real script requested directly with register_globals on:
#   include_once('../include/config.inc.php');   -> warning, nothing loaded
#   include_once('../language/'.$user['language'].'.php');
#   if ($user['status'] != 'admin') echo $lang['access_forbiden'] ...
# $lang / $user come from the request (register_globals). The real gallery
# language file is ../../language/english(.php): including it defines $lang
# again, so its English text replaces the request value.
#
# PWG_MODE
#   vuln      : 1.3.4 behaviour (display_errors on, warnings printed).
#   noerr     : same, display_errors off (no include warnings).
#   escaped   : the $lang values are HTML-escaped (XSS fixed, include still
#               open).
#   noinclude : the language include is not controllable (LFI fixed, XSS open).
#   patched   : file removed (404).
#   reflector : not PhpWebGallery — every *.php path echoes all its
#               parameters unescaped (must not be reported thanks to the
#               feeds' absent-file control).
# PWG_DIR  install folder, default /phpwebgallery ("" for the web root).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("PWG_MODE", "patched")
DIR = os.environ.get("PWG_DIR", "/phpwebgallery")
ISADMIN = DIR + "/admin/include/isadmin.inc.php"
ENGLISH = "You are not authorized to access this page"
ROOT = "/var/www/phpwebgallery/admin/include/isadmin.inc.php"

NOT_FOUND = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>"


def warn(func, target):
    return (
        "<br />\n<b>Warning</b>:  %s(%s): failed to open stream: No such file or directory in <b>%s</b> on line <b>22</b><br />\n"
        % (func, target, ROOT)
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.2.9"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Powered-By", "PHP/4.4.9")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        params = dict(parse_qsl(parts.query, keep_blank_values=True))

        if MODE == "reflector":
            if path.endswith(".php"):
                self._send(200, "<html><body>Request: " + " ".join(params.values()) + "</body></html>")
            else:
                self._send(404, NOT_FOUND)
            return

        if path != ISADMIN or MODE == "patched":
            self._send(404, NOT_FOUND)
            return

        out = ""
        if MODE != "noerr":
            out += warn("main", "../include/config.inc.php")
        lang_access = params.get("lang[access_forbiden]", "")
        lang_ident = params.get("lang[ident_title]", "")
        language = params.get("user[language]", "")
        # include_once('../language/'.$user['language'].'.php') from admin/include/
        target = "../language/" + language + ".php"
        if MODE != "noinclude" and language == "../../language/english":
            # a real file of the gallery: its strings replace $lang
            lang_access = ENGLISH
            lang_ident = "Identification"
        elif MODE != "noerr":
            out += warn("main", target)
        if MODE == "escaped":
            lang_access = html.escape(lang_access)
            lang_ident = html.escape(lang_ident)
        out += (
            '<div style="text-align:center;">' + lang_access + "<br />"
            '<a href="../identification.php">' + lang_ident + "</a></div>"
        )
        self._send(200, out)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
