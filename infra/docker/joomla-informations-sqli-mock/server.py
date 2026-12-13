#!/usr/bin/env python3
"""Joomla com_informations mock — index.php?option=com_informations&view=sousthemes&themeid=<value> SQL injection.

INFO_MODE:
  vuln     themeid is pasted into a three-column query: UNION SELECT 111,222,concat(0x4e4f43544953,A*B) shows NOCTIS<A*B>
  patched  themeid is cast to an integer, nothing computed
  always   echo/honeypot: prints the whole query string back (must stay clean)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("INFO_MODE", "patched")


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
        if u.path != "/joomla/index.php":
            return self._send(404, "Not found")
        q = parse_qs(u.query)
        ident = q.get("themeid", [""])[0]
        out = ""
        if MODE == "always":
            out = u.query
        elif MODE == "vuln":
            m = re.fullmatch(r"999\.9 union select 111,222,concat\(0x4e4f43544953,(\d+)\*(\d+)\)#", ident)
            if m:
                out = "ftp://user:pw@NOCTIS%d" % (int(m.group(1)) * int(m.group(2)))
        self._send(200, "<html><body>Joomla! informations <div>%s</div></body></html>" % out)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
