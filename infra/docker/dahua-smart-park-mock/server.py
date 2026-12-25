#!/usr/bin/env python3
"""Dahua Smart Park GIS bitmap SOAP upload. Modes: vuln, patched, noexec."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
import base64
import re
from mocklib import serve

MODE = os.environ.get("DSP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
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

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")

FILES = {}
NS = "http://response.webservice.bitmap.mapbiz.emap.dahuatech.com/"


class Dahua(Handler):
    def do_GET(self):
        if self.path == "/emap/webservice/gis/soap/bitmap?wsdl":
            self._send(200, '<wsdl:definitions targetNamespace="%s"><wsdl:operation name="uploadPicFile"/></wsdl:definitions>' % NS, "text/xml")
        elif self.path.startswith("/upload/") and self.path[8:] in FILES:
            jsp = FILES[self.path[8:]]
            m = re.search(r'"NOCTIS" \+ \((\d+)\*(\d+)\)', jsp)
            if MODE == "vuln" and m:
                del FILES[self.path[8:]]
                self._send(200, "NOCTIS%dEND" % (int(m.group(1)) * int(m.group(2))))
            else:
                self._send(200, jsp)
        else:
            self._send(404, "Not Found")

    def do_POST(self):
        body = self._body()
        m = re.search(r"<picPath>/\.\./([A-Za-z0-9_]+\.jsp)</picPath>.*<arg1>([^<]*)</arg1>", body, re.S)
        if self.path == "/emap/webservice/gis/soap/bitmap" and m:
            if MODE == "patched":
                self._send(403, '<soap:Envelope><soap:Body><soap:Fault>forbidden</soap:Fault></soap:Body></soap:Envelope>', "text/xml")
                return
            FILES[m.group(1)] = base64.b64decode(m.group(2)).decode()
            self._send(200, '<soap:Envelope><soap:Body/></soap:Envelope>', "text/xml")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Dahua, HTTPServer)
