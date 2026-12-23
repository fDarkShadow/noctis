#!/usr/bin/env python3
# Mock of WSO2 API Manager for CVE-2026-2053.
# WSO2_ROLE=mgmt (default): management listener, /services/Version.
# WSO2_ROLE=gateway: gateway listener, landing page and a /service echo API honouring WS-Addressing ReplyTo.
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

VULN = os.environ.get("WSO2_MODE", "patched") == "vuln"
GATEWAY = os.environ.get("WSO2_ROLE", "mgmt") == "gateway"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if GATEWAY and self.path == "/":
            self._send(200, '<html xmlns="http://ws.apache.org/ns/synapse"><body><H1>Welcome to APIM</H1>'
                            '<a href="/service" style="display: none">service</a></body></html>')
        elif not GATEWAY and self.path == "/services/Version":
            version = "4.0.0" if VULN else "4.6.0"
            self._send(200, '<ns:getVersionResponse xmlns:ns="http://version.services.core.carbon.wso2.org">'
                            f"<return>WSO2 API Manager-{version}</return></ns:getVersionResponse>",
                       "application/xml;charset=UTF-8")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        request = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        reply_to = re.search(rb"<wsa:ReplyTo><wsa:Address>(http://[^<]+)</wsa:Address>", request)
        if not GATEWAY or self.path != "/service":
            self._send(404, "Not found")
        elif reply_to is None:
            self._send(200, request.decode(errors="replace"), "text/xml")
        else:
            # The fixed gateway still answers the ReplyTo address, without the request message.
            body = request if VULN else b""
            try:
                urllib.request.urlopen(urllib.request.Request(
                    reply_to.group(1).decode(), data=body, headers={"Content-Type": "text/xml"}), timeout=5)
            except OSError:
                pass
            self._send(202, "")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
