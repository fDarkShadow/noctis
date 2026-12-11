#!/usr/bin/env python3
# Mock for ASUS routers: GT-AC2900 appGet.cgi authentication bypass
# (CVE-2021-32030), AiCloud /smb/ file read (CVE-2013-4937, see below) and
# RT-G32 start_apply.htm next_page reflection (CVE-2015-2676).
#
# The privileged admin handler (get_cfg_clientlist) is gated on a valid
# session. On a VULNERABLE router, the asus_token comparison mishandles a token
# whose value begins with a NUL byte, so such a token is accepted as an admin
# session and the handler returns the genuine client-list payload. A request
# WITHOUT the NUL-byte token (no token / ordinary invalid token) is still
# rejected even on the vulnerable mock — the bypass is the NUL byte, not a
# constant. A PATCHED router rejects every unauthenticated request.
import os
import html
from urllib.parse import urlparse, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("ASUS_MODE", "patched") == "vuln"
# RT-N10E (CVE-2013-3610): ASUS_QIS_CATCHALL=1 serves the quick-setup page for
# every /qis/ path (a front end that answers anything) to exercise the control.
QIS_CATCHALL = os.environ.get("ASUS_QIS_CATCHALL", "") == "1"

# RT-N10E qis/QIS_finish.htm: the quick-setup summary page. Vulnerable
# firmware (< 2.0.0.25) serves it without a login.
QIS_FINISH = (
    "<html><head><title>ASUS Wireless Router RT-N10E - Quick Setup</title></head>"
    "<body><table><tr id=\"account_item\"><td>admin</td></tr>"
    "<tr id=\"password_item\"><td>MockPassw0rd</td></tr>"
    "<tr id=\"wanip_item\"><td>0.0.0.0</td></tr></table>"
    "<style>#wanip_item{color:#000}</style></body></html>"
)

# Genuine authenticated appGet.cgi client-list response the privileged handler
# emits. Detection keys on get_cfg_clientlist / alias / model_name (real
# fields); the NOCTIS marker is only a corroborating breadcrumb, never matched.
CLIENTLIST = (
    '{"get_cfg_clientlist":[{"alias":"","model_name":"GT-AC2900",'
    '"name":"GT-AC2900","mac":"AA:BB:CC:DD:EE:FF","ip":"192.168.1.1"},'
    '{"alias":"desktop","model_name":"","name":"workstation",'
    '"mac":"11:22:33:44:55:66","ip":"192.168.1.42"}],'
    '"NOCTIS_ASUS_CONFIRMED":"1"}'
)

LOGIN = '{"error_status":"8","login_page":"Login.asp"}'

# AiCloud (CVE-2013-4937): the /smb/ WebDAV tree served the router's own /tmp
# without authentication, and /etc is a symlink to /tmp/etc on AsusWRT, so
# /smb/tmp/etc/passwd returned the passwd file rc/services.c setup_passwd()
# writes (the admin login name is the uid-0 account; the hash lives in shadow).
AICLOUD_PASSWD = (
    "admin:x:0:0:admin:/root:/bin/sh\n"
    "nas:x:100:100:nas:/dev/null:/dev/null\n"
    "nobody:x:65534:65534:nobody:/dev/null:/dev/null\n"
)


def _asus_token(cookie):
    for part in (cookie or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == "asus_token":
            return v
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path.startswith("/appGet.cgi") and "get_cfg_clientlist" in self.path:
            token = _asus_token(self.headers.get("Cookie"))
            # The CVE: a NUL byte in the token is accepted as an admin session.
            bypass = token is not None and "\x00" in token
            if VULN_MODE and bypass:
                self._send(200, CLIENTLIST, ct="application/json")
            else:
                # No valid session (or patched firmware) -> reject.
                self._send(401, LOGIN, ct="application/json")
        elif self.path.startswith("/start_apply.htm"):
            # RT-G32 start_apply.htm (CVE-2015-2676 advisory): next_page is
            # written into an inline JS string. Vulnerable firmware leaves the
            # quote raw; fixed firmware escapes it.
            nxt = parse_qs(urlparse(self.path).query).get("next_page", [""])[0]
            if not VULN_MODE:
                nxt = html.escape(nxt).replace("'", "\\x27")
            self._send(
                200,
                "<html><head><script>var restart_time = 3;\n"
                "function redirect(){ location.href = '" + nxt + "'; }\n"
                "</script></head><body onload='redirect()'></body></html>",
                ct="text/html",
            )
        elif self.path.startswith("/smb/"):
            # AiCloud WebDAV tree (CVE-2013-4937).
            if VULN_MODE and self.path == "/smb/tmp/etc/passwd":
                self._send(200, AICLOUD_PASSWD, ct="application/octet-stream")
            elif VULN_MODE and self.path.startswith("/smb/tmp/"):
                # Unauthenticated /smb/tmp/ tree, file absent (absent-file control)
                self._send(404, "<html><body>404 Not Found</body></html>", ct="text/html")
            else:
                # Fixed firmware: the tree needs an AiCloud login.
                body = b"<html><body>401 Unauthorized</body></html>"
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="AiCloud"')
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        elif self.path.startswith("/qis/"):
            if VULN_MODE and (self.path == "/qis/QIS_finish.htm" or QIS_CATCHALL):
                self._send(200, QIS_FINISH, ct="text/html")
            else:
                # Fixed firmware: the router asks for the admin login.
                body = b"<html><body>401 Unauthorized</body></html>"
                self.send_response(401)
                self.send_header("WWW-Authenticate", 'Basic realm="RT-N10E"')
                self.send_header("Content-Type", "text/html")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
