#!/usr/bin/env python3
"""D-Link DIR-850L hedwig.cgi account disclosure mock (no CVE).

HEDWIG_MODE:
  vuln     POST /hedwig.cgi with service getcfg/DEVICE.ACCOUNT.xml returns <result>OK</result> and the account list;
           other service files return <result>FAILED</result>.
  patched  every request returns <result>FAILED</result> (no session).
  canned   every request returns the same account XML (control must keep it silent).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("HEDWIG_MODE", "patched")
ACCT = ("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<hedwig><result>OK</result>"
        "<account><entry><name>Admin</name><password>noctis-mock-pass</password></entry></account></hedwig>")
FAIL = "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<hedwig><result>FAILED</result><message>no session</message></hedwig>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", "0"))
        data = self.rfile.read(n).decode("utf-8", "replace")
        if self.path != "/hedwig.cgi":
            self._send(404, "Not Found")
            return
        if MODE == "canned":
            self._send(200, ACCT)
        elif MODE == "vuln" and re.search(r"<service>[^<]*getcfg/DEVICE\.ACCOUNT\.xml</service>", data):
            self._send(200, ACCT)
        else:
            self._send(200, FAIL)

    def do_GET(self):
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
