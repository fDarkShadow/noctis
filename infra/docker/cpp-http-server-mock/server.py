#!/usr/bin/env python3
"""C++ HTTP Server mock: /files/<name> with the raw path appended to the served directory."""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln, patched, or html (an unrelated server echoing a passwd-looking text on every path)
MODE = os.environ.get("CPPHTTP_MODE", "patched")
PASSWD = b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, reason, ct, body):
        self.close_connection = True
        self.wfile.write(("HTTP/1.1 %d %s\r\nContent-Type: %s\r\nConnection: close\r\n"
                          "Content-Length: %d\r\n\r\n" % (code, reason, ct, len(body))).encode() + body)

    def do_GET(self):
        if MODE == "html":
            self._send(200, "OK", "text/html", b"<pre>root:x:0:0:example</pre>")
        elif not self.path.startswith("/files/"):
            self._send(404, "Not Found", "text/plain", b"Not found")
        else:
            target = posixpath.normpath("/srv/files/" + self.path[7:])
            if MODE == "patched" and not target.startswith("/srv/files/"):
                self._send(403, "Forbidden", "text/plain", b"Acess Denied")
            elif MODE == "vuln" and target == "/etc/passwd":
                self._send(200, "OK", "application/octet-stream", PASSWD)
            else:
                self._send(404, "Not Found", "text/plain", b"File not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
