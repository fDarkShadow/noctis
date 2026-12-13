#!/usr/bin/env python3
"""MongoDB 2.x HTTP status page mock (the web interface on the data port + 1000).

MONGO_MODE
  vuln     / answers the mongod status page (title, db version, BOOST_LIB_VERSION, databases)
  patched  / answers 404
  partial  / answers a page with the title only (no version / build / database sections)
  generic  / answers an unrelated 200 page that merely mentions "databases"
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MONGO_MODE", "patched")

PAGE = """<html><head><title>mongod mongo-host:27017</title></head><body>
<h2>mongod mongo-host:27017</h2>
<p><a href="/_commands">List all commands</a> | <a href="/_replSet">Replica set status</a></p>
<pre>
db version v2.4.9
git hash: 52fe0d21959e32a5bdbecdc62057db386e4e029c
sys info: Linux ip-10-2-29-40 2.6.21.7-2.ec2.v1.2.fc8xen #1 SMP Fri Nov 20 17:48:28 EST 2009 x86_64 BOOST_LIB_VERSION=1_49
</pre>
<p>Databases: admin, local</p>
<h4>databases</h4><table><tr><td>admin</td></tr></table>
</body></html>"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        b = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path != "/":
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, PAGE)
        if MODE == "partial":
            return self._send(200, "<html><head><title>mongod host</title></head><body>hello</body></html>")
        if MODE == "generic":
            return self._send(200, "<html><body>Manage your databases here</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
