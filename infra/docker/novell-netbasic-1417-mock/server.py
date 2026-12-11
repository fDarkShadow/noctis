#!/usr/bin/env python3
# Mock for CVE-2002-1417 — Novell NetBasic Scripting Server directory traversal.
#
# NETBASIC_MODE
#   vuln    : /nsn/..%5Cutil/<script>.bas (and web / webdemo) runs the NetWare
#             utility script and returns its output.
#   patched : any path with a ..%5C segment is rejected (404).
#   blanket : every request returns utility-script output.
from urllib.parse import unquote
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NETBASIC_MODE", "patched")

SCRIPTS = {
    "util\\chkvol.bas": "Statistics for volume SYS:\r\n  1,024 KB used by files\r\n",
    "util\\dir.bas": "Novell Script For NetWare\r\nDirectory Of SYS:\\\r\n",
    "util\\glist.bas": "====================================================\r\nUser: GUEST\r\n",
    "util\\lancard.bas": "Media Type  Ethernet\r\nInterrupt Secondary  none\r\n",
    "util\\set.bas": "SYS:NSN\\WEB\\ SYS:NSN\\TEMP\\\r\n",
    "util\\userlist.bas": "NOT-LOGGED-IN\r\n--------------\r\n",
    "web\\env.bas": "ADMSERV_ROOT=SYS:\\\r\nADMSERV_PWD=hidden\r\n",
    "webdemo\\fdir.bas": "Directory Listing Tool\r\nServer Name: NW6\r\n",
}


class Handler(BaseHTTPRequestHandler):
    server_version = "Netscape-Enterprise/3.6 SP3"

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
        path = unquote(self.path.split("?", 1)[0])
        body = None
        if MODE == "blanket":
            body = SCRIPTS["util\\chkvol.bas"]
        elif MODE == "vuln" and path.startswith("/nsn/..\\"):
            body = SCRIPTS.get(path[len("/nsn/..\\"):].replace("/", "\\"))
        if body is None:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        else:
            self._send(200, body, "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
