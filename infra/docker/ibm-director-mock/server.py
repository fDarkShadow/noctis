#!/usr/bin/env python3
"""IBM Director CIM Server CIMListener mock (CVE-2009-0880).

Answers the CIM-XML ExportIndication M-POST sent to /CIMListener/<module>.
Vuln mode: a module name with backslash traversal is resolved outside the
listener directory, so loading fails with "Cannot load module ... Unknown
exception". Patched mode: the traversal is refused ("security restrictions").
IBMDIR_REPLY=plain_error switches the vuln reply to a generic 200 export reply
without the module-load failure (must not be reported).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("IBMDIR_MODE", "patched") == "vuln"
REPLY = os.environ.get("IBMDIR_REPLY", "")

XML = ('<?xml version="1.0" encoding="utf-8" ?><CIM CIMVERSION="2.0" DTDVERSION="2.0">'
       '<MESSAGE ID="1007" PROTOCOLVERSION="1.0"><SIMPLEEXPRSP><EXPMETHODRESPONSE NAME="ExportIndication">'
       '<ERROR CODE="1" DESCRIPTION="%s"/></EXPMETHODRESPONSE></SIMPLEEXPRSP></MESSAGE></CIM>')


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args): pass

    def _send(self, code, body, extra=None):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/xml; charset=utf-8")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_MPOST(self):
        n = int(self.headers.get("Content-Length", "0") or 0)
        if n:
            self.rfile.read(n)
        path = self.path
        if not path.startswith("/CIMListener/") or self.headers.get("CIMExport") is None:
            return self._send(404, "Not found")
        hdr = {"CIMExport": "MethodResponse"}
        if "\\.." in path:
            if VULN_MODE and REPLY != "plain_error":
                return self._send(200, XML % "Cannot load module mydll: Unknown exception", hdr)
            if VULN_MODE:
                return self._send(200, XML % "Indication accepted", hdr)
            return self._send(200, XML % "Cannot initialize consumer due to security restrictions", hdr)
        return self._send(200, XML % "Indication accepted", hdr)


setattr(Handler, "do_M-POST", Handler.do_MPOST)

if __name__ == "__main__":
    serve(Handler, HTTPServer)
