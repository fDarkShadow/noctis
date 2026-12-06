#!/usr/bin/env python3
"""Moxa EDR-G903 secure router web interface mock — /xml/net_led_xml
(CVE-2016-0875 / -0876 / -0877 / -0878 / -0879, firmware 3.4.11 and earlier).

MOXA_EDR_MODE:
  vuln             — firmware 3.4.11: the status XML is served without login
  patched          — firmware 3.4.12: device files need a login, the request
                     is redirected to the login page
  patched_catchall — a web server answering 200 with the same HTML help page
                     for every path; the page quotes the tags as escaped text
  vuln_ledstate    — firmware 3.4.11 variant whose status XML holds link
                     states instead of addresses, with attributes on the
                     <ethN> elements and a self-closing <thermal/>
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("MOXA_EDR_MODE", "patched")

LOGIN = (
    "<html><head><title>Moxa EDR-G903</title></head><body>"
    "<form method=\"post\" action=\"/init.asp\">"
    "Username <input name=\"Username\"> Password <input type=\"password\" name=\"Password\">"
    "<input type=\"submit\" value=\"Login\"></form></body></html>"
)

STATUS_XML = (
    '<?xml version="1.0" encoding="ISO-8859-1"?>\n<net_led>\n'
    "<pwr1>1</pwr1>\n<pwr2>0</pwr2>\n<fault>0</fault>\n"
    "<eth0>192.168.127.254</eth0>\n<eth1>10.20.30.1</eth1>\n<eth2></eth2>\n"
    "<thermal>41</thermal>\n<vpn>0</vpn>\n</net_led>\n"
)

LEDSTATE_XML = (
    '<?xml version="1.0" encoding="ISO-8859-1"?>\n<net_led>\n'
    '<eth1 color="green">1</eth1>\n<eth2 color="off">0</eth2>\n<eth10>1000</eth10>\n'
    "<thermal/>\n</net_led>\n"
)

CATCHALL = (
    "<html><head><title>Router help</title></head><body>"
    "<p>Example status file: &lt;eth0&gt;192.168.127.254&lt;/eth0&gt; "
    "&lt;thermal&gt;41&lt;/thermal&gt;</p></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "patched_catchall":
            self._send(200, CATCHALL)
        elif path == "/xml/net_led_xml":
            if MODE == "vuln":
                self._send(200, STATUS_XML, "text/xml")
            elif MODE == "vuln_ledstate":
                self._send(200, LEDSTATE_XML, "text/xml")
            else:
                self._send(302, "", extra={"Location": "/Login.asp"})
        elif path in ("/", "/Login.asp", "/index.asp"):
            self._send(200, LOGIN)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
