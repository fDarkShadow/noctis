#!/usr/bin/env python3
"""Mock for NETGEAR routers. Ported alongside the OpenVAS NASL detections (GPL-2.0-only).
vuln and patched behaviours are both realistic so the TN is non-trivial.

Consumers (see infra/docker/MOCKS.md):
  - CVE-2016-6277 (/cgi-bin/;uname...) — CVE_2016_6277_MODE=vuln|patched
  - CVE-2016-10174/10175/10176 WNR2000 (/BRS_netgear_success.html) — CVE_2016_6277_MODE=vuln|patched
  - CVE-2017-5521 (/ 401 token + /passwordrecovered.cgi) — CVE_2017_5521_MODE=
      vuln          token from the 401 page is required (strict token check)
      vuln_anytoken no token on /, any numeric id is accepted (pre-fix firmware variant)
      patched       recovery page refuses the token (security questions form)
      patched_notoken  no token on /, recovery page refuses any id (TN for the random-id branch)"""
import os, ssl, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("CVE_2016_6277_MODE", "patched") == "vuln"
MODE_5521 = os.environ.get("CVE_2017_5521_MODE", "patched")
TOKEN_5521 = "1484757381"

UNAUTH_PAGE_5521 = (
    '<html><head><title>401 Unauthorized</title>'
    '<meta http-equiv="refresh" content="0; url=unauth.cgi?id=%s"></head>'
    '<body onload="top.location.href=\'unauth.cgi?id=%s\'">'
    '<h1>401 Unauthorized</h1><p>Access to this resource is denied, your client has not supplied '
    'the correct authentication.</p></body></html>\n'
)

RECOVERED_PAGE_5521 = (
    '<html><head><title>NETGEAR Router R7000</title></head><body>'
    '<form><table><tr><td colspan=2><b>Router Password Recovered</b></td></tr>'
    '<tr><td colspan=2>You can now log into the router using username "admin" and this recovered password.</td></tr>'
    '<tr><td align="right">Router Admin Username</td><td>admin</td></tr>'
    '<tr><td align="right">Router Admin Password</td><td>NoctisMockS3cret</td></tr>'
    '</table></form></body></html>\n'
)

QUESTIONS_PAGE_5521 = (
    '<html><head><title>NETGEAR Router R7000</title></head><body>'
    '<form method=post action=passwordrecovered.cgi><table>'
    '<tr><td colspan=2><b>Router Admin Password Recovery</b></td></tr>'
    '<tr><td colspan=2>Please answer the security questions to recover your router password.</td></tr>'
    '<tr><td align="right">Question 1</td><td><input name=answer1></td></tr>'
    '<tr><td align="right">Question 2</td><td><input name=answer2></td></tr>'
    '</table></form></body></html>\n'
)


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
        # --- CVE-2017-5521 ---------------------------------------------------
        if path == "/":
            self._start(401)
            self._h("WWW-Authenticate", 'Basic realm="NETGEAR R7000"')
            self._h("Content-Type", "text/html")
            if MODE_5521 in ("vuln_anytoken", "patched_notoken"):
                self._finish("<html><head><title>401 Unauthorized</title></head><body>"
                             "<h1>401 Unauthorized</h1></body></html>\n")
            else:
                self._finish(UNAUTH_PAGE_5521 % (TOKEN_5521, TOKEN_5521))
            return
        if path.startswith("/passwordrecovered.cgi"):
            q = path.split("?", 1)[1] if "?" in path else ""
            tok = ""
            for kv in q.split("&"):
                if kv.startswith("id="):
                    tok = kv[3:]
            ok = (MODE_5521 == "vuln" and tok == TOKEN_5521) or \
                 (MODE_5521 == "vuln_anytoken" and tok.isdigit())
            self._start(200)
            self._h("Content-Type", "text/html")
            self._finish(RECOVERED_PAGE_5521 if ok else QUESTIONS_PAGE_5521)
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
