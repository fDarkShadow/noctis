#!/usr/bin/env python3
"""Mock for CVE-2005-1500 — myBloggie 2.1.x search.php keyword SQL injection.

Vuln (myBloggie 2.1.1 - 2.1.3): search.php escapes the keyword (addslashes / magic quotes)
and then strips "+ - * ~ \" ( ) < > \\" from each keyword. The stripping removes the
backslash that escaped a quote, so the quote reaches the posts query
    ... AND ( subject like '%<kw>%' OR message like '%<kw>%' ) ...
unescaped; the script echoes the MySQL error. A lone quote therefore prints
"You have an error in your SQL syntax", a balanced one does not. MYBLOGGIE_MODE=vuln also
serves the pre-2.1.1-final index.php?mode=viewid&post_id=<n>' error (post_id not intval'd).
Patched: the quote stays escaped and post_id is intval()'d — no SQL error.
Viewid: the original 2.1.1 — only the viewid post_id error, search.php is clean.
Alwayserr (TN): every search page prints the same SQL error text, whatever the keyword.
MYBLOGGIE_DIR (e.g. /mybloggie) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MYBLOGGIE_MODE", "patched")
BASE = os.environ.get("MYBLOGGIE_DIR", "").rstrip("/")
SQL_ERR = ("You have an error in your SQL syntax; check the manual that corresponds to your "
           "MySQL server version for the right syntax to use near ''%' OR message like '%'%' ) "
           "Order by' at line 2")
HEAD = ("<html><head><title>myBloggie</title></head><body><div class=\"menu\">"
        "<a class=\"menu\" href=\"http://www.mywebland.com\">myBloggie 2.1.1 &copy; 2004</a>"
        "</div>")


def quotes_unbalanced(s):
    # search.php: addslashes() then str_replace of the strip list (backslash included).
    s = re.sub(r"[+\-*~\"()<>\\]", "", s)
    return s.count("'") % 2 == 1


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
        url = urllib.parse.urlsplit(self.path)
        if url.path not in (BASE + "/", BASE + "/index.php"):
            return self._send(404, "<h1>Not Found</h1>")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        mode = q.get("mode", [""])[0]
        if mode == "search":
            kw = q.get("keyword", [""])[0]
            err = ""
            if MODE == "alwayserr" or (MODE == "vuln" and quotes_unbalanced(kw)):
                err = SQL_ERR
            return self._send(200, HEAD + err + "<p>Your search did not find any match.</p></body></html>")
        if mode == "viewid":
            pid = q.get("post_id", ["1"])[0]
            if MODE in ("vuln", "viewid") and pid.count("'") % 2 == 1:
                return self._send(200, HEAD + SQL_ERR + "</body></html>")
            return self._send(200, HEAD + "<p>Post Id selected not VALID</p></body></html>")
        return self._send(200, HEAD + "<h1>My Blog</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
