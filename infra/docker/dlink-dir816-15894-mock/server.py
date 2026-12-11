#!/usr/bin/env python3
"""D-Link DIR-816L mock — CVE-2020-15894 (getcfg.php serves DEVICE.ACCOUNT,
including the admin password, without authentication).

DIR816_CFG_MODE=vuln      getcfg.php with _POST_SERVICES=DEVICE.ACCOUNT answers the account XML.
DIR816_CFG_MODE=patched   getcfg.php answers an authorization error.
DIR816_CFG_MODE=catchall  every path answers the account XML (honeypot): the
                          feed's random-path control must drop it.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, unquote

from mocklib import serve

MODE = os.environ.get("DIR816_CFG_MODE", "patched")
ACCOUNT = ("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<postxml><module>"
           "<service>DEVICE.ACCOUNT</service><device><account><seqno>1</seqno>"
           "<max>2</max><count>1</count><entry><uid>USR-</uid><name>Admin</name>"
           "<usrid></usrid><password>Sup3rS3cret</password><group>0</group>"
           "<description></description></entry></account></device></module></postxml>\n")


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

    def do_GET(self):
        url = urlsplit(self.path)
        q = unquote(url.query)
        asks_account = "_POST_SERVICES=DEVICE.ACCOUNT" in q.split("\n")
        if MODE == "catchall":
            self._send(200, ACCOUNT)
        elif url.path == "/getcfg.php" and asks_account:
            if MODE == "vuln":
                self._send(200, ACCOUNT)
            else:
                self._send(200, "<?xml version=\"1.0\"?><postxml><result>FAILED</result>"
                           "<message>No modules for Authorized Group</message></postxml>\n")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>\n", "text/html")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
