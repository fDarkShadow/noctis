#!/usr/bin/env python3
"""Mock for Sun AnswerBook2 <= 1.4.4 dwhttpd help search (CVE-2005-0548/0549).

/ab2/Help_C/@Ab2HelpSearch writes the DwebQuery parameter back into the result
page without encoding it (reflected XSS). dwhttpd answers
"Server: dwhttpd/4.1a6 (Inso; sun5)".

Modes (AB2_MODE):
  vuln     DwebQuery written back raw.
  echo     vuln + every other path also echoes the query (TN: witness).
  patched  DwebQuery HTML-encoded.
  other    not dwhttpd (Server: Apache): TN, gate.
"""
import html
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("AB2_MODE", "patched")
SERVER = "Apache/2.4" if MODE == "other" else "dwhttpd/4.1a6 (Inso; sun5)"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        if u.path == "/":
            self._send(200, "<HTML><BODY><H1>AnswerBook2</H1></BODY></HTML>\n")
        elif u.path == "/ab2/Help_C/@Ab2HelpSearch" and MODE != "other":
            dq = q.get("DwebQuery", [""])[0]
            shown = dq if MODE in ("vuln", "echo") else html.escape(dq)
            self._send(200, "<HTML><BODY><H1>Search results</H1>"
                       "<P>Results for: %s</P></BODY></HTML>\n" % shown)
        elif MODE == "echo":
            self._send(200, "<HTML><BODY>" + urllib.parse.unquote(u.query) + "</BODY></HTML>")
        else:
            self._send(404, "Not found")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
