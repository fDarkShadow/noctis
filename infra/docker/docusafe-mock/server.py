#!/usr/bin/env python3
"""GateSoft Docusafe (classic ASP) mock — CVE-2010-4736.

DOCUSAFE_MODE:
  vuln     ECO.asp splices ECO_ID into the SQL query: a malformed value yields the
           JET "query expression" error page (HTTP 500).
  patched  ECO_ID is validated as a number (no error, no reflection).
  echo     not Docusafe: catch-all 200 page echoing the decoded request URL raw.
DOCUSAFE_DIR: install dir (default /docusafe; "" = web root).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("DOCUSAFE_MODE", "patched")
BASE = os.environ.get("DOCUSAFE_DIR", "/docusafe")

PAGE = "<html><head><title>DocuSafe</title></head><body>{content}</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Server", "Microsoft-IIS/6.0")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = {k.lower(): v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        path = u.path.lower()
        if MODE == "echo":
            self._send(200, "<html><head><title>Echo</title></head><body>You asked for "
                       + unquote(self.path) + "</body></html>")
        elif path == (BASE + "/main.asp").lower():
            self._send(200, PAGE.format(content="<h1>Welcome to DocuSafe</h1>"))
        elif path == (BASE + "/eco.asp").lower():
            eco = q.get("eco_id", "")
            if re.fullmatch(r"[0-9]+", eco):
                self._send(200, PAGE.format(content="<p>Document #%s</p>" % eco))
            elif MODE == "vuln":
                self._send(500, "<font face=\"Arial\" size=2><p>Microsoft JET Database Engine</font> "
                           "<font face=\"Arial\" size=2>error '80040e14'</font>\n<p>\n"
                           "<font face=\"Arial\" size=2>Syntax error (missing operator) in query "
                           "expression 'ECO_ID = %s'.</font>\n<p>\n<font face=\"Arial\" size=2>"
                           "%s/ECO.asp</font>, line 31\n" % (eco, BASE))
            else:
                self._send(200, PAGE.format(content="<p>Invalid document.</p>"))
        else:
            self._send(404, "<html><body><h1>The page cannot be found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
