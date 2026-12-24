#!/usr/bin/env python3
"""Dell Storage Manager Data Collector SOAP mock (CVE-2025-43995). DSM_MODE: vuln (built-in id accepted),
patched (fault), open (any identifiers get the list, so the control must suppress it), echo (reflects the request)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DSM_MODE", "patched")
LIST = ('<?xml version="1.0"?><S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body>'
        '<ns2:ApiCommandResponse xmlns:ns2="http://WebServer.WebServices.compellent.com/"><return>'
        '&lt;compapi&gt;&lt;EmUser&gt;&lt;InstanceId&gt;434226&lt;/InstanceId&gt;'
        '&lt;InstanceName&gt;admin&lt;/InstanceName&gt;&lt;/EmUser&gt;&lt;/compapi&gt;'
        '</return></ns2:ApiCommandResponse></S:Body></S:Envelope>')
FAULT = ('<?xml version="1.0"?><S:Envelope xmlns:S="http://schemas.xmlsoap.org/soap/envelope/"><S:Body>'
         '<ns2:ApiCommandResponse xmlns:ns2="http://WebServer.WebServices.compellent.com/"><return>'
         '&lt;compapi&gt;&lt;Successful&gt;False&lt;/Successful&gt;&lt;/compapi&gt;'
         '</return></ns2:ApiCommandResponse></S:Body></S:Envelope>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        req = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        if MODE == "echo":
            return self._send(200, req, "text/xml")
        if urlsplit(self.path).path != "/CompellentApiServices/CompellentAPIServices" or "<Command>GetList</Command>" not in req:
            return self._send(404, "Not found")
        known = "<SessionKey>1</SessionKey><UserId>434223</UserId>" in req
        ok = MODE == "open" or (MODE == "vuln" and known)
        self._send(200, LIST if ok else FAULT, "text/xml")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
