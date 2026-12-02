#!/usr/bin/env python3
# Mock for CVE-2017-14942 — Intelbras Roteador Wireless N WRN cookie auth bypass.
#
# Both modes serve the same Intelbras WRN web UI fingerprint (login page) and
# redirect unauthenticated requests for protected pages to /login.asp.
#
# Vuln mode: a request carrying the cookie "admin:language=..." is treated as an
#   authenticated admin session, so /cgi-bin/DownloadCfg/RouterCfm.cfg returns
#   the configuration backup (wps_device_name=INTELBRAS Wireless, http_username,
#   http_passwd, lan_gateway, wl_version, wps_device_pin).
# Patched mode: the cookie is ignored; RouterCfm.cfg always redirects to the
#   login page → zero findings.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("INTELBRAS_MODE", "patched") == "vuln"

LOGIN_PAGE = (
    "<html><head><title>Intelbras WRN 150</title></head>"
    "<body><form action=\"/LoginCheck\" method=\"post\">"
    "Usuario <input name=\"Username\"> Senha <input type=\"password\" name=\"Password\">"
    "</form></body></html>"
)

CONFIG = (
    "sys.workmode=route\n"
    "wan0_proto=dhcp\n"
    "lan_ipaddr=10.0.0.1\n"
    "lan_gateway=10.0.0.1\n"
    "lan_netmask=255.255.255.0\n"
    "http_username=admin\n"
    "http_passwd=NoctisMockSecret\n"
    "wl_version=v1.0.1\n"
    "wl0_ssid=INTELBRAS\n"
    "wps_device_name=INTELBRAS Wireless N 150\n"
    "wps_device_pin=12345670\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _redirect_login(self):
        self._send(302, "", extra={"Location": "/login.asp"})

    def _admin_session(self):
        # The vulnerable httpd only checks that an "admin:language" cookie exists.
        return VULN_MODE and "admin:language=" in self.headers.get("Cookie", "")

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/login.asp"):
            self._send(200, LOGIN_PAGE)
        elif path == "/cgi-bin/DownloadCfg/RouterCfm.cfg":
            if self._admin_session():
                self._send(200, CONFIG, ct="config/conf",
                           extra={"Content-Disposition": "attachment; filename=RouterCfm.cfg"})
            else:
                self._redirect_login()
        else:
            self._redirect_login()

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
