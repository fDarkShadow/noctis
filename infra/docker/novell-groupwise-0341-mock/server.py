#!/usr/bin/env python3
"""Mock for the Novell GroupWise web interface GWWEB.EXE HTMLVER path disclosure (CVE-2002-0341).

Feed: tests/vulnerabilities/novell-groupwise/CVE-2002-0341.yaml

GROUPWISE_HTMLVER_MODE:
  vuln     — /GW5/GWWEB.EXE?GET-CONTEXT&HTMLVER=<x> answers with "Could not find file SYS:..."
  vuln_root— same, but only on /GWWEB.EXE (the second NASL URL)
  patched  — the CGI rejects the request with a generic error
  blanket  — every URL returns a page quoting the error text (feed must stay silent)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("GROUPWISE_HTMLVER_MODE", "patched")

ERR = ("<html><body><h3>GroupWise WebAccess</h3><p>Could not find file "
       "SYS:\\WEBSERV\\TEMPLATE\\{v}\\LOGIN.HTM</p></body></html>")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if MODE == "blanket":
            return self._send(200, ERR.format(v="X"))
        cgi = path.upper()
        ok_path = {"vuln": ("/GW5/GWWEB.EXE", "/GWWEB.EXE"),
                   "vuln_root": ("/GWWEB.EXE",)}.get(MODE, ())
        if cgi in ok_path and "GET-CONTEXT" in query.upper():
            v = "AAA"
            for kv in query.split("&"):
                if kv.upper().startswith("HTMLVER="):
                    v = kv.split("=", 1)[1]
            return self._send(200, ERR.format(v=v))
        if cgi in ("/GW5/GWWEB.EXE", "/GWWEB.EXE"):
            return self._send(400, "<html><body>Bad request</body></html>")
        return self._send(404, "<html><body>Not found</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
