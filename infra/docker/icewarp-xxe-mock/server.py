#!/usr/bin/env python3
"""IceWarp WebMail XML-RPC (/rpc/gw.html) XXE mock.

ICEWARP_XXE_MODE:
  vuln       GET gw.html -> "Invalid XML request"; LoginUser -> session id; ConvertVersit with the
             php://filter entity on /etc/passwd -> base64 of a passwd stub (only that entity is emulated)
  patched    gateway answers, entities are ignored (no base64 run)
  reflector  honeypot: every POST echoes a long base64 run of a passwd stub, entity or not
"""
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ICEWARP_XXE_MODE", "patched")
PASSWD = ("root:x:0:0:root:/root:/bin/bash\n" + "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n" * 6).encode()
B64 = base64.b64encode(PASSWD).decode()
ENTITY = re.compile(rb'<!ENTITY bar SYSTEM "php://filter/read=convert.base64-encode/resource=/etc/passwd">')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, body):
        body = body.encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/xml")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/rpc/gw.html":
            self._send("Invalid XML request")
        else:
            self.send_error(404)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.path != "/rpc/gw.html":
            return self.send_error(404)
        if b"LoginUser" in body:
            return self._send("<?xml version=\"1.0\"?><methodResponse><params><param><value>sid4f2a91c3</value></param></params></methodResponse>")
        if MODE == "reflector" or (MODE == "vuln" and ENTITY.search(body)):
            return self._send("<?xml version=\"1.0\"?><methodResponse><params><param><value>%s</value></param></params></methodResponse>" % B64)
        self._send("<?xml version=\"1.0\"?><methodResponse><params><param><value>VTTest;noctis</value></param></params></methodResponse>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
