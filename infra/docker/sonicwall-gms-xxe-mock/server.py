#!/usr/bin/env python3
"""Dell SonicWALL GMS / Analyzer / UMA XML-RPC service (TCP 21009) XXE mock.

GMS_MODE:
  vuln     the XML parser resolves file:/// entities and quotes the document in its parse error
  patched  DOCTYPE declarations are refused
  echo     honeypot that answers every POST 200 with the request body
Any POST gets an XML-RPC methodResponse (fault) like a stock XML-RPC server.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("GMS_MODE", "patched")
FILES = {
    "etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
    "C:/windows/win.ini": "; for 16-bit app support\n[fonts]\n[extensions]\n",
    "C:/boot.ini": "[boot loader]\ntimeout=30\n",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _fault(self, msg):
        msg = msg.replace("&", "&amp;").replace("<", "&lt;")
        self._send(200, '<?xml version="1.0" encoding="UTF-8"?><methodResponse><fault><value><struct>'
                        '<member><name>faultCode</name><value><int>0</int></value></member>'
                        '<member><name>faultString</name><value>%s</value></member>'
                        '</struct></value></fault></methodResponse>' % msg)

    def do_GET(self):
        self._send(404, "Not Found", "text/plain")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode(errors="replace")
        if MODE == "echo":
            return self._send(200, raw)
        if "<!DOCTYPE" in raw:
            if MODE != "vuln":
                return self._fault("DOCTYPE is disallowed")
            m = re.search(r'<!ENTITY (\w+) SYSTEM "file:///([^"]+)"', raw)
            content = FILES.get(m.group(2), "") if m else ""
            return self._fault("Failed to parse XML-RPC request: " + content)
        m = re.search(r"<methodName>([^<]*)</methodName>", raw)
        self._fault("No such handler: %s" % (m.group(1) if m else ""))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
