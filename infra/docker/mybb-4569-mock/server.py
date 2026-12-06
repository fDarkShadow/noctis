#!/usr/bin/env python3
"""MyBB Userbar plugin mock — userbarsettings.php image2 SQL injection (CVE-2011-4569).

vuln:    the POSTed image2 field lands unsanitised in a query; a stray quote or an EXTRACTVALUE()
         expression makes the "database" fail and MyBB prints its SQL error page.
         MYBB_USERBAR_DB=nox emulates a database that rejects EXTRACTVALUE (syntax error only).
patched: image2 is cast to an integer; every request returns the settings page.
"""
import os
import re
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit, unquote

from mocklib import serve

VULN_MODE = os.environ.get("MYBB_USERBAR_MODE", "patched") == "vuln"
NO_XPATH = os.environ.get("MYBB_USERBAR_DB", "") == "nox"

XPATH = re.compile(r"^\d+'? AND EXTRACTVALUE\(1,CONCAT\(0x7e,(\d+)\*(\d+)\)\)(?:-- -)?$")


def error_page(msg, query):
    return (
        "<html><head><title>MyBB SQL Error</title></head><body><div id=\"content\"><h2>MyBB SQL Error</h2>"
        "<div id=\"error\"><p>MyBB has experienced an internal SQL error and cannot continue.</p>"
        "<dl><dt>SQL Error:</dt><dd>%s</dd><dt>Query:</dt><dd>%s</dd></dl></div></div></body></html>"
        % (escape(msg), escape(query))
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if urlsplit(self.path).path not in ("/userbarsettings.php", "/forum/userbarsettings.php"):
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        return self._send(200, "<form method=\"post\"><input name=\"image2\"></form>")

    def do_POST(self):
        if urlsplit(self.path).path not in ("/userbarsettings.php", "/forum/userbarsettings.php"):
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        n = int(self.headers.get("Content-Length", "0") or 0)
        q = dict(parse_qsl(self.rfile.read(n).decode("latin-1"), keep_blank_values=True))
        val = q.get("image2")
        if val is None:
            return self._send(200, "")
        if VULN_MODE and not val.isdigit():
            query = "UPDATE mybb_userbars SET image2='%s' WHERE uid='1'" % val
            m = XPATH.match(val)
            if m and not NO_XPATH:
                prod = int(m.group(1)) * int(m.group(2))
                return self._send(200, error_page("1105 - XPATH syntax error: '~%d'" % prod, query))
            if "'" in val and not m:
                tail = val.split("'", 1)[1]
                return self._send(200, error_page(
                    "1064 - You have an error in your SQL syntax; check the manual that corresponds to "
                    "your MySQL server version for the right syntax to use near ''%s'' at line 1" % tail, query))
            if m:
                return self._send(200, error_page(
                    "1064 - You have an error in your SQL syntax; check the manual for the right syntax "
                    "to use near 'EXTRACTVALUE' at line 1", query))
        return self._send(200, "<div class=\"ok\">Settings saved</div>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
