#!/usr/bin/env python3
"""D-Link DIR-868L mock — /getcfg.php authorization bypass (CVE-2019-17506).

DLINK17506_MODE=vuln     the CGI wrapper turns a POSTed `AUTHORIZED_GROUP=1\n`
                         into the session's authorization global (bypass).
DLINK17506_MODE=patched  AUTHORIZED_GROUP only comes from the session; an
                         anonymous client is always "Not authorized".
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("DLINK17506_MODE", "patched") == "vuln"

MODULES = {
    "DEVICE.TIME": (
        "\t<device>\n\t\t<time>\n\t\t\t<ntp><enable>1</enable><server>ntp1.dlink.com</server></ntp>\n"
        "\t\t\t<timezone>21</timezone>\n\t\t</time>\n\t</device>\n"
    ),
    "DEVICE.HOSTNAME": "\t<device>\n\t\t<hostname>dlinkrouter</hostname>\n\t</device>\n",
    "DEVICE.ACCOUNT": (
        "\t<device>\n\t\t<account>\n\t\t\t<seqno>1</seqno><max>2</max><count>1</count>\n"
        "\t\t\t<entry><name>Admin</name><password>mock-not-a-real-secret</password></entry>\n"
        "\t\t</account>\n\t</device>\n"
    ),
}

LOGIN_PAGE = "<html><head><title>D-LINK SYSTEMS, INC. | WIRELESS ROUTER | HOME</title></head><body>DIR-868L</body></html>"


def getcfg(body):
    form = parse_qs(body, keep_blank_values=True)
    services = form.get("SERVICES", [""])[0]
    # Only the vulnerable wrapper honours a client-supplied, newline-terminated
    # AUTHORIZED_GROUP (the `%0a` injection); a plain value is ignored on both.
    group = form.get("AUTHORIZED_GROUP", [""])[0]
    authorized = VULN_MODE and group.endswith("\n") and group.strip().isdigit() and int(group.strip()) >= 0
    out = '<?xml version="1.0" encoding="utf-8"?>\n<postxml>\n'
    if authorized:
        for svc in services.split(","):
            if svc in MODULES:
                out += "<module>\n\t<service>%s</service>\n%s</module>\n" % (svc, MODULES[svc])
    else:
        out += "\t<result>FAILED</result>\n\t<message>Not authorized</message>\n"
    return out + "</postxml>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path in ("/", "/index.php"):
            self._send(200, LOGIN_PAGE)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("latin-1") if length else ""
        if path == "/getcfg.php":
            self._send(200, getcfg(body), "text/xml")
        else:
            self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
