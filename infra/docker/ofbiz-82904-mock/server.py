#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("OFBIZ_MODE", "patched") == "vuln"
PREFIX = os.environ.get("OFBIZ_PREFIX", "")
OTHER = os.environ.get("OFBIZ_OTHER") == "1"
ROUTE = PREFIX + "/accounting/control/getFinAccountTransRunningTotalAndBalances"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if OTHER:
            # another application answering every path with its own "no rows" error
            self._send(200, '{"_ERROR_MESSAGE_":"No rows to process"}', "application/json")
        elif self.path != ROUTE:
            self._send(404, "<html><title>HTTP Status 404</title></html>")
        elif VULN_MODE:
            self._send(200, '//{"_ERROR_MESSAGE_":"Error calling event: org.apache.ofbiz.webapp.event.EventHandlerException: '
                            'No rows to process","thisRequestUri":"getFinAccountTransRunningTotalAndBalances"}',
                       "application/json;charset=UTF-8")
        else:
            self._send(401, '<html><title>OFBiz: Accounting Manager: Login</title><form name="loginform">'
                            '<input type="password" name="PASSWORD"/></form></html>')

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
