#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("CROWD2926_MODE", "patched") == "vuln"

FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n",
    "/C:/windows/win.ini": "; for 16-bit app support\n[fonts]\n[extensions]\n[files]\n",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/xml"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.split("?")[0] == "/crowd/services":
            self._send(200, "<html><body>Invalid SOAP request</body></html>", "text/html")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        if self.path != "/crowd/services/SecurityServer":
            return self._send(404, "Not found", "text/plain")
        if "<!DOCTYPE" in body and not VULN_MODE:
            return self._send(500, "<soapenv:Fault><faultstring>DOCTYPE is disallowed</faultstring></soapenv:Fault>")
        m = re.search(r'<!ENTITY\s+(\w+)\s+SYSTEM\s+"file://([^"]+)"', body)
        content = FILES.get(m.group(2), "") if m else ""
        self._send(500, "<soapenv:Fault><faultstring>Invalid credential ?%s</faultstring></soapenv:Fault>" % content)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
