#!/usr/bin/env python3
"""Mock for CVE-2015-3035 (TP-LINK Archer / TL-WDR / TL-WR /login/ path traversal).

Ported alongside the OpenVAS NASL 2015/gb_tp_link_lfi_cve_2015_3035.nasl (GPL-2.0-only).
Both modes identify as a TP-LINK router (`Server: Router Webserver` + a TP-LINK Basic realm),
so the feed's fingerprint gate passes on both and the TN is non-trivial:
  vuln    — a raw path under /login/ that climbs with ../ and ends in etc/passwd is served
            from the filesystem root (200 + passwd lines).
  patched — the same request is refused with 404; the banner is unchanged.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("TPLINK_MODE", "patched") == "vuln"

PASSWD = (
    "root:x:0:0:root:/root:/bin/sh\n"
    "Admin:x:0:0:root:/root:/bin/sh\n"
    "bin:x:1:1:bin:/bin:/sbin/nologin\n"
    "nobody:x:99:99:Nobody:/:/sbin/nologin\n"
)


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "Router Webserver"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path  # raw request-target: http.server does not normalise ../
        if path == "/":
            self._send(
                401,
                "<html><body>401 Unauthorized - TP-LINK Archer C7</body></html>\n",
                extra={"WWW-Authenticate": 'Basic realm="TP-LINK Wireless Dual Band Gigabit Router Archer C7"'},
            )
        elif VULN_MODE and path.startswith("/login/") and "../" in path and path.endswith("etc/passwd"):
            self._send(200, PASSWD, ct="text/plain")
        else:
            self._send(404, "<html><body>404 Not Found</body></html>\n")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
