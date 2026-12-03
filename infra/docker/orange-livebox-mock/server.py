#!/usr/bin/env python3
"""Mock for CVE-2018-20377 — Orange Livebox (Arcadyan ARV7519) Wi-Fi credential disclosure.

vuln:    /get_getnetworkconf.cgi answers an unauthenticated GET with the Wi-Fi
         configuration, one value per `<BR>` line (SSID, Wi-Fi key, security
         protocol), like firmware 00.96.320S / 00.96.00.96.613. The key holds a
         `-` and a `!` on purpose: the NASL's `[0-9a-zA-Z_]+` second field misses it.
patched: like 00.96.00.96.613E, the CGI sits behind the admin login (HTTP 401
         Basic auth) — same path, same realm as the rest of the UI, no leak.
Both:    `/` serves the Livebox login page.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("ORANGE_LIVEBOX_MODE", "patched") == "vuln"

NETWORK_CONF = (
    "<html>\n<body>\n"
    "Orange-5A3C<BR>\n"
    "Noct1s-Wifi-Key!<BR>\n"
    "WPA2-PSK<BR>\n"
    "</body>\n</html>\n"
)

LOGIN_PAGE = (
    "<html><head><title>Livebox</title></head><body>"
    "<form action=\"/login.cgi\" method=\"post\">Orange Livebox - "
    "<input name=\"user\"><input type=\"password\" name=\"pws\"></form>"
    "</body></html>\n"
)

UNAUTHORIZED = "<html><head><title>401 Unauthorized</title></head><body><h1>401 Unauthorized</h1></body></html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode("latin-1")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path == "/":
            self._send(200, LOGIN_PAGE)
        elif VULN_MODE and path == "/get_getnetworkconf.cgi":
            self._send(200, NETWORK_CONF)
        else:
            self._send(401, UNAUTHORIZED,
                       extra=[("WWW-Authenticate", 'Basic realm="Livebox"')])

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
