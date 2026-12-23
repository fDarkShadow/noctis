#!/usr/bin/env python3
"""WebAlliance preapproval.asmx mock. WA_MODE: vuln | patched | noisy | other."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("WA_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in (headers or {}).items():
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html><body>Incorrect syntax near</body></html>")
        if self.path == "/preapproval.asmx?WSDL":
            wsdl = ('<?xml version="1.0"?><wsdl:definitions targetNamespace="http://tempuri.org/">'
                    '<s:element name="GetUser"><s:element name="sUserID"/></s:element></wsdl:definitions>')
            return self._send(200, wsdl, "text/xml; charset=utf-8")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        if MODE == "other" or self.path != "/preapproval.asmx":
            return self._send(404, "Not found")
        found = re.search(r"<tem:sUserID>(.*?)</tem:sUserID>", body)
        value = found.group(1) if found else ""
        error = ""
        if MODE == "noisy" or (MODE == "vuln" and "'" in value):
            error = ("Incorrect syntax near '" + value.rstrip("'") + "'.\nUnclosed quotation mark after the "
                     "character string ''.")
        reply = ('<?xml version="1.0"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/">'
                 '<soap:Body><GetUserResponse xmlns="http://tempuri.org/"><GetUserResult>' + error
                 + "</GetUserResult></GetUserResponse></soap:Body></soap:Envelope>")
        return self._send(200, reply, "text/xml; charset=utf-8")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
