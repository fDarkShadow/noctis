#!/usr/bin/env python3
"""MiniDVBLinux web interface. Modes: vuln, patched (web password check on), other (another product), echo."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("MOCK_MODE", "patched")
PENDING = []

HOME = '<html><head><title>MLD@Home</title></head><body>All Rights Reserved! by MiniDVBLinux</body></html>'
LOGIN = '<form name="setup" method="post" action=""><input type="password" name="password" value="" /></form>'
SETUP = ('<form name="setup" method="post" action="">'
         '<input type="hidden" name="SYSTEM_PASSWORD_command" value="/etc/setup/base.sh setpassword">'
         '<input type="text" name="SYSTEM_PASSWORD" value=""></form>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        site = query.get("site", [""])[0]
        if MODE == "echo":
            return self._send(200, HOME + "<pre class='log'>" + unquote(self.path) + "</pre>"
                              + "<script>window.location.href='?site=commands&x'</script>")
        if MODE == "other":
            return self._send(200, "<html><head><title>Set-top box</title></head><body>Welcome</body></html>")
        if not site:
            return self._send(200, HOME)
        if MODE != "vuln":
            return self._send(200, LOGIN)
        if site == "setup":
            return self._send(200, SETUP)
        if site == "commands":
            out = ""
            if PENDING:
                m = re.fullmatch(r"echo NOCTIS''(\d+)", PENDING.pop())
                if m:
                    out = "<pre class='log'>\nNOCTIS%s\n</pre>" % m.group(1)
            command = query.get("command", [""])[0]
            if command:
                PENDING.append(command)
                out += "<script>window.location.href='?site=commands&section=system'</script>"
            return self._send(200, out or "<ul class='row navi'></ul>")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
