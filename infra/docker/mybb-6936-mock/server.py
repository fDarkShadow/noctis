#!/usr/bin/env python3
"""MyBB Ajaxfs plugin mock — ajaxfs.php tooltip/usertooltip SQL injection (CVE-2013-6936).

vuln:    the parameter lands unsanitised in a query; a stray quote or an EXTRACTVALUE()
         expression makes the "database" fail and MyBB prints its SQL error page.
         MYBB_AJAXFS_DB=nox emulates a database that rejects EXTRACTVALUE (syntax error only).
patched: the parameter is cast to an integer; every request returns the tooltip.
"""
import os
import re
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("MYBB_AJAXFS_MODE", "patched") == "vuln"
NO_XPATH = os.environ.get("MYBB_AJAXFS_DB", "") == "nox"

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
        u = urlsplit(self.path)
        if u.path not in ("/ajaxfs.php", "/forum/ajaxfs.php"):
            return self._send(404, "<html><body><h1>Not Found</h1></body></html>")
        q = dict(parse_qsl(u.query, keep_blank_values=True))
        val = q.get("usertooltip", q.get("tooltip"))
        if val is None:
            return self._send(200, "")
        if VULN_MODE and not val.isdigit():
            query = "SELECT uid, username FROM mybb_users WHERE uid='%s'" % val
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
        return self._send(200, "<div class=\"tooltip\">Posts: 12 &middot; Threads: 3</div>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
