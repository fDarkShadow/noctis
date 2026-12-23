#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("DOCKWATCH_MODE", "patched")

SESSION = "PHPSESSID=noctis0mock0session"
LOGIN = "<html><head><title>Dockwatch - noctis-mock</title></head><body>login</body></html>"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html><head><title>Other</title></head></html>",
                              headers=[("Set-Cookie", SESSION + "; path=/")])
        path = self.path.split("?")[0]
        if path in ("/", "/index.php", "/login.php"):
            head = [("Set-Cookie", SESSION + "; path=/")]
            if path != "/login.php":
                # The redirect is sent but the script keeps running (both builds).
                head.append(("Location", "login.php"))
                return self._send(302, LOGIN, headers=head)
            return self._send(200, LOGIN, headers=head)
        self._send(404, "not found")

    def do_POST(self):
        body = self._body()
        if MODE == "other" or self.path != "/ajax/compose.php":
            return self._send(404, "not found")
        if SESSION not in self.headers.get("Cookie", ""):
            return self._send(400, "Error: You should use the UI, its much prettier.")
        form = parse_qs(body)
        out = ""
        if form.get("m") == ["composePull"]:
            compose_path = form.get("composePath", [""])[0]
            m = re.search(r"echo NOCTIS\$\(\((\d+)\*(\d+)\)\)", compose_path)
            if MODE == "vuln" and m:
                out = "NOCTIS%d\n" % (int(m.group(1)) * int(m.group(2)))
            else:
                # escapeshellarg: the whole value is one (missing) directory name.
                out = "sh: cd: can't cd to %s: No such file or directory\n" % compose_path
        self._send(302, out, headers=[("Location", "login.php")])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
