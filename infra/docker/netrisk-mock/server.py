#!/usr/bin/env python3
"""NetRisk mock — unauthenticated admin/change_submit.php (CVE-2008-7155).

NetRisk (phprisk.org browser game) 1.9.7 and earlier run the admin panel's
password-change handler, admin/change_submit.php?username=<u>&new_pass=<p>,
without any session check. The public exploit (exploit-db 4842) treats a reply
containing "username->" as success; the NetRisk source itself is no longer
published, so the handler output below is reconstructed around that marker.
The index page names the product and version ("NetRisk <x.y.z>"), which is
what version-based checks read.

Modes (NETRISK_MODE):
  vuln          NetRisk 1.9.7, handler runs anonymously (prints its trace).
  vuln_noproof  NetRisk 1.9.5, handler path removed/blocked (404) -> only the
                version fallback can fire.
  vuln_hidden   index page names NetRisk but no version; handler runs.
  patched       NetRisk 2.0, handler redirects anonymous users to the login.
  other         not NetRisk: generic PHP site whose change_submit.php echoes
                the "username->" trace (proves the product gate).
NETRISK_DIR (default "") is the install directory, e.g. "/netrisk".
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("NETRISK_MODE", "patched")
BASE = os.environ.get("NETRISK_DIR", "").rstrip("/")
VERSION = {"vuln": "1.9.7", "vuln_noproof": "1.9.5", "patched": "2.0"}.get(MODE, "")

# Password store of the fake install: the handler only touches existing users.
USERS = {"admin": "5f4dcc3b5aa765d61d8327deb882cf99"}


def index_page():
    if MODE == "other":
        return "<html><head><title>My Game Site</title></head><body>Welcome</body></html>"
    footer = "Powered by NetRisk %s" % VERSION if VERSION else "Powered by NetRisk"
    return (
        "<html><head><title>NetRisk</title></head><body>\n"
        "<div id=\"menu\"><a href=\"index.php?page=gamebrowser\">Game Browser</a> | "
        "<a href=\"index.php?page=register\">Register</a></div>\n"
        "<form method=\"post\" action=\"login.php\">Login: <input name=\"login\"> "
        "Password: <input type=\"password\" name=\"pass\"></form>\n"
        "<div id=\"footer\">%s &copy; phprisk.org</div>\n"
        "</body></html>" % footer
    )


class Handler(BaseHTTPRequestHandler):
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
        url = urlsplit(self.path)
        path = url.path
        if path in (BASE + "/index.php", BASE + "/"):
            self._send(200, index_page())
        elif path == BASE + "/admin/change_submit.php":
            if MODE in ("vuln", "vuln_hidden", "other"):
                q = parse_qs(url.query)
                user = q.get("username", [""])[0]
                changed = 0
                if user in USERS and MODE != "other":
                    changed = 1  # never reached by the feed: random username
                self._send(200, "username->%s<br>\nrows->%d<br>\n" % (user, changed))
            elif MODE == "patched":
                self._send(302, "", extra={"Location": BASE + "/index.php?page=login"})
            else:
                self._send(404, "<h1>Not Found</h1>")
        else:
            self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
