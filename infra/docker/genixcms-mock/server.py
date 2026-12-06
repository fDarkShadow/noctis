#!/usr/bin/env python3
"""Mock for GeniXCMS 0.0.3 — register.php userid error-based SQLi (CVE-2015-3933).

GENIXCMS_MODE=vuln: register.php puts the (double URL-decoded) userid into its query; the
error-based pattern
  'and(select 1 from (select count(*),concat(char(78,67,84),A*B,floor(rand(0)*2))x
   from information_schema.tables group by x)a)and'
makes MySQL print "Duplicate entry 'NCT<A*B>1' for key 'group_key'" in the page. SQL is
emulated, only that expression shape is understood; any other userid with a quote gives a
generic syntax error.
GENIXCMS_MODE=patched: userid is escaped, a normal "invalid userid" page is shown.
GENIXCMS_DIR (e.g. /cms) serves the install under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GENIXCMS_MODE", "patched")
BASE = os.environ.get("GENIXCMS_DIR", "").rstrip("/")

HOME = (
    '<!DOCTYPE html><html><head><meta name="generator" content="GeniXCMS">'
    '<meta name="description" content="Free and Opensource CMS">GeniXCMS</head>'
    "<body>Welcome</body></html>"
)
INJ = re.compile(
    r"concat\(char\(78,67,84\),(\d+)\*(\d+),floor\(rand\(0\)\*2\)\)xfrominformation_schema\.tablesgroupbyx\)a\)",
    re.I,
)


def register(body):
    userid = urllib.parse.parse_qs(body, keep_blank_values=True).get("userid", [""])[0]
    if MODE != "vuln":
        return "<html><body>Invalid userid.</body></html>"
    sql = urllib.parse.unquote(userid)  # the script decodes the value a second time
    m = INJ.search(re.sub(r"%20|\s+", "", sql))
    if m:
        return ("<html><body>Duplicate entry 'NCT%d1' for key 'group_key'</body></html>"
                % (int(m.group(1)) * int(m.group(2))))
    if "'" in sql:
        return "<html><body>You have an error in your SQL syntax</body></html>"
    return "<html><body>Registration failed.</body></html>"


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
        path = urllib.parse.urlsplit(self.path).path
        if path in (BASE + "/index.php", BASE + "/") and BASE != "":
            self._send(200, HOME)
        elif path in ("/index.php", "/") and BASE == "":
            self._send(200, HOME)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        path = urllib.parse.urlsplit(self.path).path
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(n).decode("latin-1")
        if path == BASE + "/register.php":
            self._send(200, register(body))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
