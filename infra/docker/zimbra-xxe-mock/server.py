#!/usr/bin/env python3
import os, re, ssl, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("ZIMBRA_XXE_MODE", "patched") == "vuln"

AUTODISCOVER_PATH = "/autodiscover/autodiscover.xml"

PASSWD_BODY = (
    b'<?xml version="1.0"?>'
    b'<Autodiscover xmlns="http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a">'
    b"<Response><User><EMailAddress>"
    b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    b"</EMailAddress></User></Response></Autodiscover>"
)

SAFE_BODY = (
    b'<?xml version="1.0"?>'
    b"<Autodiscover><Response><Error>XXE not supported</Error></Response></Autodiscover>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/xml"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length) if length > 0 else b""

    def do_POST(self):
        path = self.path.split("?")[0]
        if path.lower() != AUTODISCOVER_PATH:
            self._send(404, b"Not found")
            return

        raw = self._read_body()

        if not VULN_MODE:
            self._send(200, SAFE_BODY)
            return
        # Vulnerable parser: resolve the external entity. Only a file that
        # exists (/etc/passwd) comes back; a missing one is a parse error.
        m = re.search(rb'<!ENTITY\s+\w+\s+SYSTEM\s+"([^"]*)"', raw)
        if not m:
            self._send(200, SAFE_BODY)
        elif m.group(1) == b"file:///etc/passwd":
            self._send(200, PASSWD_BODY)
        else:
            self._send(503, b'<?xml version="1.0"?><Autodiscover><Response><Error>'
                            b"java.io.FileNotFoundException: " + m.group(1)[7:] +
                            b" (No such file or directory)</Error></Response></Autodiscover>")

    def do_GET(self):
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
