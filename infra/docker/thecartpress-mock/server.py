#!/usr/bin/env python3
"""TheCartPress checkout/CheckoutEditor.php tcp_class_path file inclusion mock (no CVE).

GET <dir>/wp-content/plugins/thecartpress/checkout/CheckoutEditor.php?...&tcp_class_path=/<file>   (dir: "", /wordpress, /blog)

TCP_MODE
  vuln     /etc/passwd, /boot.ini and /windows/win.ini are printed, other files give a blank page
  patched  tcp_class_path is ignored: blank page
  blanket  honeypot: every request prints the files
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("TCP_MODE", "patched")
FILES = {
    "/etc/passwd": "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/bin/false\n",
    "/boot.ini": "[boot loader]\ntimeout=30\n",
    "/windows/win.ini": "; for 16-bit app support\n[fonts]\n",
}
SCRIPT = "/wp-content/plugins/thecartpress/checkout/CheckoutEditor.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        path = u.path
        for b in ("/wordpress", "/blog"):
            if path.startswith(b + "/"):
                path = path[len(b):]
        if path != SCRIPT:
            return self._send(404, "Not found")
        cp = (parse_qs(u.query, keep_blank_values=True).get("tcp_class_path") or [""])[0]
        out = ""
        if MODE == "blanket":
            out = "".join(FILES.values())
        elif MODE == "vuln":
            out = FILES.get(cp, "")
        self._send(200, "<html>" + out + "</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
