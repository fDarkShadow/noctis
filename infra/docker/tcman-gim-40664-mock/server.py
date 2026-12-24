#!/usr/bin/env python3
"""TCMAN GIM user-management page methods mock. GIM_MODE: vuln | bound | refusal | patched | other | catchall."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GIM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/GIMWeb/WS/PDAWebService.asmx?WSDL":
            name = "OtherService" if MODE == "other" else "PDAWebService"
            return self._send(200, '<wsdl:definitions><wsdl:service name="%s"/>'
                                   '<wsdl:operation name="ValidateUserAndWS"/></wsdl:definitions>' % name, "text/xml")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "catchall":
            return self._send(200, '{"d":[{"User":"x"}]}')
        if self.path != "/GIMWeb/PC/frmGestionUser.aspx/GetData":
            return self._send(404, "Not found", "text/plain")
        if MODE in ("vuln", "other"):
            return self._send(200, '{"d":[{"User":"admin"}]}')
        if MODE == "bound":
            return self._send(500, '{"Message":"Invalid web service call, missing value for parameter: \\u0027id\\u0027."}')
        if MODE == "refusal":
            return self._send(200, '{"d":"Session expired"}')
        self._send(401, '{"Message":"Authentication failed."}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
