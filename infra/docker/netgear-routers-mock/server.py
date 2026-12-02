#!/usr/bin/env python3
"""Mock for CVE-2016-6277 and CVE-2016-10174/10175/10176 (WNR2000). Ported alongside the OpenVAS NASL detections (GPL-2.0-only).
vuln and patched behaviours are both realistic so the TN is non-trivial."""
import os, ssl, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("CVE_2016_6277_MODE", "patched") == "vuln"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _start(self, code):
        self._body = b""
        self._code = code
        self._hdrs = []

    def _h(self, k, v):
        self._hdrs.append((k, v))

    def _finish(self, body):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(self._code)
        for k, v in self._hdrs:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(n).decode("latin-1", "replace") if n else ""

    def _route(self, method):
        path = self.path
        body = self._read_body()
        vuln = VULN
        cookie = self.headers.get("Cookie", "")
        if (vuln and (path.startswith("/cgi-bin/;uname"))):
            self._start(200)
            self._finish('Linux Netgear 2.6.36 #1 SMP PREEMPT Tue Jan 1 00:00:00 UTC 2016 armv7l unknown\n')
            return
        if (path.startswith("/cgi-bin/;uname")):
            self._start(200)
            self._h('Content-Type', 'text/html')
            self._finish('<html><head><title>NETGEAR Routers RCE Vulnerability</title></head><body><h1>Welcome</h1><p>Please sign in to continue.</p><form method=post action=/login><input name=user><input name=pass type=password></form></body></html>\n')
            return
        # CVE-2016-10174/10175/10176 (NETGEAR WNR2000): the setup-wizard success
        # page is served without authentication and embeds the serial number.
        # Patched firmware puts it behind HTTP Basic auth.
        if path.split("?", 1)[0] == "/BRS_netgear_success.html":
            if vuln:
                self._start(200)
                self._h("Content-Type", "text/html")
                self._finish(
                    '<html><head><title>NETGEAR Router WNR2000v5</title>\n'
                    '<link rel="stylesheet" href="/style/form.css">\n'
                    '<script>\nvar sn="4LG1234567890";\nvar model="wnr2000v5";\n'
                    'var success_msg="Congratulations! You are connected to the Internet.";\n'
                    '</script></head>\n<body><div id="netgear_genie">'
                    'NETGEAR genie setup complete</div></body></html>\n'
                )
            else:
                self._start(401)
                self._h("WWW-Authenticate", 'Basic realm="NETGEAR WNR2000v5"')
                self._h("Content-Type", "text/html")
                self._finish("<html><head><title>401 Unauthorized</title></head>"
                             "<body>NETGEAR wnr2000 - 401 Unauthorized</body></html>\n")
            return
        # default
        self._start(404)
        self._h("Content-Type", "text/plain")
        self._finish("Not found\n")

    def do_GET(self):
        self._route("GET")

    def do_POST(self):
        self._route("POST")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
