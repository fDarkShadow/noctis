#!/usr/bin/env python3
"""RitsBlog blogAdmin/jobs.php login SQLi mock (no CVE).

RITS_MODE
  vuln      /blog/blogAdmin/jobs.php?j=login accepts p=1'or'1&'=1 (wrong passwords are refused)
  patched   the injected password is refused
  catchall  every path answers 200 with the success message
"""
import os
from urllib.parse import urlsplit, parse_qsl
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("RITS_MODE", "patched")
OK = "Password found. Loging in...<script>location='index.php'</script>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        q = dict(parse_qsl(u.query, keep_blank_values=True))
        if MODE == "catchall":
            self._send(200, OK)
        elif u.path == "/blog/blogAdmin/jobs.php":
            if MODE == "vuln" and q.get("j") == "login" and q.get("p") == "1'or'1" and q.get("'") == "1":
                self._send(200, OK)
            else:
                self._send(200, "<html>Wrong password</html>")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
