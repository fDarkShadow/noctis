#!/usr/bin/env python3
"""Oracle 9iAS mod_plsql mock — "No DAD configuration Found" error page (CVE-2002-0569).

PLSQL_MODE:
  vuln      /pls/<dad>/<procedure> for an unknown DAD answers 200 with the
            "No DAD configuration Found" page, echoing the DAD name and the
            procedure path without HTML escaping.
  patched   same page, but the echoed values are HTML-escaped.
  reflector honeypot: EVERY path (not only /pls/) answers the unescaped
            "No DAD configuration Found" page — the feed's control must
            keep it clean.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("PLSQL_MODE", "patched")


def dad_page(dad, proc, url):
    return (
        "<HTML><HEAD><TITLE>No DAD configuration Found</TITLE></HEAD>\n"
        "<BODY>\n<H2>No DAD configuration Found</H2>\n"
        "DAD name: " + dad + "<BR>\n"
        "PROCEDURE  : " + proc + "<BR>\n"
        "URL        : " + url + "<BR>\n"
        "PARAMETERS :<BR>\n===========<BR>\n"
        "<HR>\nOracle HTTP Server Powered by Apache/1.3.19 (Unix) mod_plsql/3.0.9.8.3b\n"
        "</BODY></HTML>\n"
    )


class Handler(BaseHTTPRequestHandler):
    server_version = "Oracle HTTP Server Powered by Apache/1.3.19 (Unix) mod_plsql/3.0.9.8.3b"
    sys_version = ""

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
        url = "http://" + (self.headers.get("Host") or "localhost") + self.path
        if MODE == "reflector":
            self._send(200, dad_page("help", unquote(path), url))
            return
        if path.startswith("/pls/"):
            parts = path[len("/pls/"):].split("/", 1)
            dad = unquote(parts[0])
            proc = unquote(parts[1]) if len(parts) > 1 else ""
            if MODE == "vuln":
                self._send(200, dad_page(dad, proc, url))
            else:
                self._send(200, dad_page(html.escape(dad), html.escape(proc), html.escape(url)))
            return
        if path == "/":
            self._send(200, "<HTML><BODY><H1>Oracle9i Application Server</H1></BODY></HTML>\n")
            return
        self._send(404, "<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD><BODY><H1>Not Found</H1>"
                   "The requested URL " + html.escape(unquote(path)) + " was not found on this server.</BODY></HTML>\n")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
