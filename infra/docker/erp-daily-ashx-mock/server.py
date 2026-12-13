#!/usr/bin/env python3
"""ERP (Enterprise Resource Planning) mock — Portal/WUC/daily.ashx title Oracle SQL injection.

ERP_MODE:
  vuln     title is placed in an Oracle query: the utl_inaddr payload makes the error reply carry the value the
           database computed ("ORA-29257: host NOCTIS<A*B> unknown" plus the SYS.UTL_INADDR trace).
  patched  title is bound as a parameter: never an error.
  echo     honeypot printing the whole query string on every page (the product is never computed).
ERP_DIR  install folder, default "" (web root).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

MODE = os.environ.get("ERP_MODE", "patched")
DIR = os.environ.get("ERP_DIR", "")
HOME = "<html><body><h1>  erp  </h1><p>>  erp  <</p></body></html>"
PAYLOAD = re.compile(r"utl_inaddr\.get_host_address\(\(select\s+'NOCTIS'\|\|to_char\((\d+)\*(\d+)\)", re.I)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, HOME + "<pre>" + unquote_plus(u.query) + "</pre>")
        if u.path in (DIR + "/", DIR + "/index.aspx") or (DIR == "" and u.path == "/"):
            return self._send(200, HOME)
        if u.path == DIR + "/Portal/WUC/daily.ashx":
            title = parse_qs(u.query, keep_blank_values=True).get("title", [""])[0]
            m = PAYLOAD.search(title)
            if MODE == "vuln" and m:
                n = int(m.group(1)) * int(m.group(2))
                return self._send(500, "<html><body>Oracle Database error: ORA-29257: host NOCTIS%d unknown\n"
                                  "ORA-06512: at \"SYS.UTL_INADDR\", line 4\n at daily.ProcessRequest</body></html>" % n)
            return self._send(200, "<html><body>ok</body></html>")
        self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
