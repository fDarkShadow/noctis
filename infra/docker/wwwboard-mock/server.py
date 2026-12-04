#!/usr/bin/env python3
"""WWWBoard mock — passwd.txt left readable under the web root (CVE-1999-0953).

WWWBOARD_MODE:
  vuln            stock install under /wwwboard/: wwwboard.html (posts to wwwboard.pl) and
                  passwd.txt with the shipped WebAdmin entry (crypt of "WebBoard")
  vuln_custom     board at the web root, passwd.txt with an admin-changed hash
                  (exercises the wwwboard.html gate + generic user:hash branch)
  vuln_orphan     only /wwwboard/passwd.txt with the shipped entry, no wwwboard.html
                  (exercises the stock-hash branch that needs no gate)
  patched         board present, passwd.txt denied (moved out of / protected in the web root)
  patched_nogate  a user:hash-looking passwd.txt at the root but no WWWBoard page —
                  must NOT be reported (not a WWWBoard install)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WWWBOARD_MODE", "patched")

STOCK_PASSWD = "WebAdmin:aepTOqxOi4i8U\n"
CUSTOM_PASSWD = "boardadmin:Xy7Qe1lPz9mRk\n"

BOARD_HTML = """<html>
  <head>
    <title>WWWBoard Version 2.0</title>
  </head>
  <body>
    <center><h1>WWWBoard Version 2.0</h1></center>
    <hr size=7 width=75%>
    <center>[ <a href="#post">Post Message</a> ] [ <a href="faq.html">FAQ</a> ]</center>
    <hr size=7 width=75%>
    <ul>
<!--begin-->
    </ul>
    <hr size=7 width=75%><p>
    <a name="post"><center><h2>Post A Message!</h2></center></a>
    <form method=POST action="/cgi-bin/wwwboard.pl">
    Name: <input type=text name="name" size=30><br>
    E-Mail: <input type=text name="email" size=30><p>
    Subject: <input type=text name="subject" size=30><p>
    Message:<br><textarea COLS=50 ROWS=10 name="body"></textarea><p>
    <input type=submit value="Post Message"> <input type=reset>
    </form>
  </body>
</html>
"""

INDEX = "<html><head><title>Welcome</title></head><body><h1>It works!</h1></body></html>\n"


def routes():
    if MODE == "vuln":
        return {"/wwwboard/wwwboard.html": BOARD_HTML, "/wwwboard/passwd.txt": STOCK_PASSWD}
    if MODE == "vuln_custom":
        return {"/wwwboard.html": BOARD_HTML, "/passwd.txt": CUSTOM_PASSWD}
    if MODE == "vuln_orphan":
        return {"/wwwboard/passwd.txt": STOCK_PASSWD}
    if MODE == "patched_nogate":
        return {"/passwd.txt": CUSTOM_PASSWD}
    # patched: the board is there, passwd.txt is not readable
    return {"/wwwboard/wwwboard.html": BOARD_HTML, "/wwwboard.html": BOARD_HTML}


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
        path = self.path.split("?", 1)[0]
        table = routes()
        if path in table:
            ct = "text/plain" if path.endswith(".txt") else "text/html"
            self._send(200, table[path], ct)
        elif path.endswith("/passwd.txt"):
            self._send(403, "<html><body><h1>Forbidden</h1></body></html>\n")
        elif path == "/":
            self._send(200, INDEX)
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
