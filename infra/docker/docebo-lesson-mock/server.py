#!/usr/bin/env python3
"""DoceboLMS 1.2 lesson.php id injection (CVE-2018-25170).

DOCEBO_MODE=vuln    : a quote in id gives the MySQL syntax error
DOCEBO_MODE=patched : the value is escaped
DOCEBO_MODE=other   : same error from an application that is not Spaghettilearning
"""
import os
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DOCEBO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode(errors="replace")

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path == "/index.php":
            footer = "" if MODE == "other" else '<a href="http://www.spaghettilearning.com">Spaghettilearning</a>'
            self._send(200, "<html><title>e-learning</title>%s</html>" % footer)
        elif path == "/modules/progcourse/lesson.php":
            value = unquote(query.partition("id=")[2])
            error = ""
            if MODE != "patched" and "'" in value:
                error = (
                    "You have an error in your SQL syntax; check the manual that corresponds to your MySQL "
                    "server version for the right syntax to use near '%s',NOW())' at line 1" % value.split("'", 1)[1]
                )
            self._send(200, error + "<script>self.close();</script>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
