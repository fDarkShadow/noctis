#!/usr/bin/env python3
# Mock for CVE-2002-1634 — Novell NetWare Novonyx web server default sample files.
#
# NOVONYX_MODE
#   vuln    : the default sample paths return the pages the samples generate.
#   patched : sample files removed (404).
#   blanket : every path returns a page holding the markers (catch-all).
#   honeypot: any request returns a 200 echoing marker text for *.bas / *.pl paths.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("NOVONYX_MODE", "patched")

PAGES = {
    "/netbasic/websinfo.bas": "<html><title>NetBasic WebPro Demo</title><body>Novell NetWare 5.1 WebPro</body></html>",
    "/lcgi/sewse.nlm?sys:/novonyx/suitespot/docs/sewse/misc/allfield.jse": "<html>ScriptEase:WSE sample ALLFIELD.JSE</html>",
    "/perl/samples/lancgi.pl": "<html><pre>LAN Boards\nBoard 1  Media Type: Ethernet</pre></html>",
    "/perl/samples/volscgi.pl": "<html><pre>Volume SYS  Total Space 1000 MB  Free Space 400 MB</pre></html>",
    "/perl/samples/env.pl": "SERVER_SOFTWARE=Novell\nGATEWAY_INTERFACE=CGI/1.1\n",
    "/nsn/env.bas": "SERVER_SOFTWARE=Novell\nGATEWAY_INTERFACE=CGI/1.1\n",
    "/nsn/fdir.bas": "<html>Directory Listing Tool<br>Server Name: NW51</html>",
}
MARK = "SERVER_SOFTWARE=Novell\nGATEWAY_INTERFACE=CGI/1.1\n"


class Handler(BaseHTTPRequestHandler):
    server_version = "Netscape-Enterprise/3.6"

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
        body = None
        if MODE == "vuln":
            body = PAGES.get(self.path)
        elif MODE == "blanket":
            body = MARK
        elif MODE == "honeypot" and self.path.split("?")[0].endswith((".bas", ".pl")):
            body = MARK
        if body is None:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
        else:
            self._send(200, body)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
