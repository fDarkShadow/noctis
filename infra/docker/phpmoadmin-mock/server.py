#!/usr/bin/env python3
"""phpMoAdmin mock — listRows `find` parameter code injection (CVE-2015-2208).

phpMoAdmin (moadmin.php, MongoDB admin tool in a single PHP file) evaluates the
`find` GET parameter of the listRows action when it starts with "array":
    eval('$find = ' . $_GET['find'] . ';');
so `find=array();<php code>` runs PHP code on the server, before any row is read.
The page itself carries "phpMoAdmin" in its title/header.

The PHP evaluation is emulated for exactly one injected form:
    array();echo '<prefix>'.(<a>*<b>).'<suffix>';
which prints <prefix><a×b><suffix> into the page, like PHP would.

Modes (PHPMOADMIN_MODE):
  vuln     moadmin.php / wu-moadmin.php evaluate `find`.
  patched  same pages, but `find` is only used as a query filter (never eval'd).
  reflect  honeypot: the pages echo every request value raw (incl. the
           expression) and print a fake "result" without computing anything.
PHPMOADMIN_DIR (default "") is the install directory, e.g. "/phpmoadmin".
PHPMOADMIN_FILE (default "moadmin.php") is the script name.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PHPMOADMIN_MODE", "vuln")
DIR = os.environ.get("PHPMOADMIN_DIR", "").rstrip("/")
FILE = os.environ.get("PHPMOADMIN_FILE", "moadmin.php")

PAGE = """<!DOCTYPE html>
<html><head><title>phpMoAdmin</title></head>
<body><div id="header"><h1>phpMoAdmin</h1></div>
{content}
</body></html>
"""

EXPR = re.compile(r"^array\(\);\s*echo\s*'([A-Za-z0-9_]{1,32})'\s*\.\s*\(\s*(\d{1,12})\s*\*\s*(\d{1,12})\s*\)\s*\.\s*'([A-Za-z0-9_]{1,32})'\s*;?$")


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
        url = urlsplit(self.path)
        if url.path != "%s/%s" % (DIR, FILE):
            self._send(404, "Not found", "text/plain")
            return
        q = parse_qs(url.query)
        find = q.get("find", [""])[0].strip()
        content = "<p>Databases: admin</p>"
        if q.get("action", [""])[0] == "listRows":
            content = "<p>Collection: %s</p>" % html.escape(q.get("collection", [""])[0])
            if MODE == "reflect":
                content += "<p>find: %s</p><p>result: %s</p>" % (find, find)
            elif MODE == "vuln" and find.startswith("array"):
                m = EXPR.match(find)
                if m:
                    content += m.group(1) + str(int(m.group(2)) * int(m.group(3))) + m.group(4)
            if MODE != "reflect":
                content += '<input name="find" value="%s">' % html.escape(find, quote=True)
        self._send(200, PAGE.format(content=content))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
