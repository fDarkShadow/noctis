#!/usr/bin/env python3
"""SOAPpy SOAP server mock — CVE-2014-3242 / CVE-2014-3243 (XXE file disclosure).

SOAPPY_MODE:
  vuln    — DOCTYPE external entities in the SOAP request are expanded and the value
            of the echoed parameter comes back in the response (canned /etc/passwd).
  patched — DOCTYPE rejected with a SOAP fault that never expands or echoes the entity.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("SOAPPY_MODE", "patched") == "vuln"

FAKE_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
)
ENTITY_RE = re.compile(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"([^"]*)"\s*>')
ENV = ('<?xml version="1.0" encoding="UTF-8"?>\n<SOAP-ENV:Envelope '
       'xmlns:SOAP-ENV="http://schemas.xmlsoap.org/soap/envelope/"><SOAP-ENV:Body>%s'
       '</SOAP-ENV:Body></SOAP-ENV:Envelope>\n')


class Handler(BaseHTTPRequestHandler):
    server_version = "SOAPpy 0.12.5 (Python 2.7.6)"
    sys_version = ""

    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/xml; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(405, "<html><body>SOAPpy server: POST only</body></html>", "text/html")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        req = self.rfile.read(n).decode("utf-8", "replace") if n else ""
        if "<!DOCTYPE" in req and not VULN:
            self._send(500, ENV % "<SOAP-ENV:Fault><faultcode>SOAP-ENV:Client</faultcode>"
                                  "<faultstring>DOCTYPE not allowed</faultstring></SOAP-ENV:Fault>")
            return
        ents = dict(ENTITY_RE.findall(req))
        value = "hello"
        m = re.search(r'<v1[^>]*>&(\w+);</v1>', req)
        if m and m.group(1) in ents:
            path = ents[m.group(1)]
            path = path[len("file://"):] if path.startswith("file://") else path
            if path == "/etc/passwd":
                value = FAKE_PASSWD
            else:
                self._send(500, ENV % "<SOAP-ENV:Fault><faultcode>SOAP-ENV:Server</faultcode>"
                                      "<faultstring>I/O error</faultstring></SOAP-ENV:Fault>")
                return
        self._send(200, ENV % ('<echoResponse><v1 xsi:type="xsd:string">%s</v1></echoResponse>' % value))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
