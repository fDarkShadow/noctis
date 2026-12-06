#!/usr/bin/env python3
"""Novell Web Server NDS browser (NDSOBJ.NLM via LCGI) mock — CVE-1999-1020.

NDS_MODE:
  vuln      the browser answers unauthenticated clients with the tree list
  patched   browser unloaded: its URLs answer 404 (default)
  auth      browser still mapped but [Public] has no rights: 401 login challenge
  catchall  every URL answers 200 with the tree-list page (honeypot / catch-all)
  redirect  every URL except /home answers 302 to /home, which carries the tree list
  error     the browser URLs answer 500 with an error page quoting "Available NDS Trees"
NDS_PATH: the one URL the vuln browser is mapped on (default /lcgi).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("NDS_MODE", "patched")
NDS_PATH = os.environ.get("NDS_PATH", "/lcgi")
BROWSER_PATHS = {"/lcgi", "/lcgi-bin", "/LCGI", "/apage/lcgi-bin", "/lcgi/ndsobj.nlm", "/nds/"}

TREE_PAGE = """<HTML><HEAD><TITLE>NDS Browser</TITLE></HEAD>
<BODY BGCOLOR="#FFFFFF">
<H2><IMG SRC="/cgi/ndsobj/images/root32.gif" ALT="Root"> Available NDS Trees</H2>
<UL>
<LI><A HREF="/lcgi/ndsobj.nlm/NOCTIS_TREE"><IMG SRC="/cgi/ndsobj/images/tree32.gif" ALT="Tree"> NOCTIS_TREE</A>
</UL>
</BODY></HTML>
"""


class Handler(BaseHTTPRequestHandler):
    server_version = "Novell-HTTP-Server/3.1R1"
    sys_version = ""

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

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "catchall":
            self._send(200, TREE_PAGE)
        elif MODE == "redirect" and path != "/home":
            self._send(302, "", extra={"Location": "/home"})
        elif MODE == "redirect":
            self._send(200, TREE_PAGE)
        elif MODE == "error" and path in BROWSER_PATHS:
            self._send(500, "<HTML><BODY><H1>500 Server Error</H1>NDSOBJ: could not build "
                       "Available NDS Trees: no tree found.</BODY></HTML>")
        elif MODE == "vuln" and path == NDS_PATH:
            self._send(200, TREE_PAGE)
        elif MODE == "auth" and path in BROWSER_PATHS:
            self._send(401, "<HTML><BODY><H1>401 Unauthorized</H1>Login to the NDS tree required.</BODY></HTML>",
                       extra={"WWW-Authenticate": 'Basic realm="NDS"'})
        elif path == "/":
            self._send(200, "<HTML><HEAD><TITLE>Novell Web Server</TITLE></HEAD><BODY>Welcome</BODY></HTML>")
        else:
            self._send(404, "<HTML><BODY><H1>404 Not Found</H1></BODY></HTML>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
