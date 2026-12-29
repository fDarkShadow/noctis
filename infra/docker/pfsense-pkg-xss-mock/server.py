#!/usr/bin/env python3
"""pfSense web interface mock: CSRF + session login, haproxy_stats.php (CVE-2025-34172) and
suricata_filecheck.php (CVE-2025-34175), following the replies of the package sources before and after the fix."""
import html
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit
from mocklib import serve

VULN = os.environ.get("PFSENSE_PKG_MODE", "patched") == "vuln"
USER = "noctis"
PASSWORD = "N0ctis&p+w=%x"
CSRF = "sid:" + secrets.token_hex(20) + ",1767000000"
SESSIONS = set()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _login_page(self, headers=()):
        self._send(200, '<html><head><title>pfSense - Login</title>'
                   '<script>var csrfMagicToken = "%s";var csrfMagicName = "__csrf_magic";</script></head>'
                   '<body>Login to pfSense</body></html>' % CSRF,
                   headers or [("Set-Cookie", "PHPSESSID=" + secrets.token_hex(13) + "; path=/")])

    def _signed_in(self):
        cookie = self.headers.get("Cookie", "")
        return any("PHPSESSID=" + s in cookie for s in SESSIONS)

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1"))
        ok = (form.get("__csrf_magic") == [CSRF] and form.get("usernamefld") == [USER]
              and form.get("passwordfld") == [PASSWORD])
        if not ok:
            self._login_page()
            return
        sid = secrets.token_hex(13)
        SESSIONS.add(sid)
        self._send(302, "", [("Location", "/"), ("Set-Cookie", "PHPSESSID=" + sid + "; path=/")])

    def do_GET(self):
        url = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(url.query).items()}
        if not self._signed_in():
            self._login_page()
            return
        if url.path == "/haproxy/haproxy_stats.php":
            name = q.get("showsticktablecontent", "")
            if VULN:
                self._send(200, "<td colspan='2'>Contents of the sticktable: %s<br/></td>" % name)
            else:
                self._send(200, "<h2>Stats</h2><h2>HAProxy stick-tables</h2>")
        elif url.path == "/suricata/suricata_filecheck.php":
            value = q.get("filehash", "")
            if VULN:
                self._send(200, '<a target="_blank" href="https://www.virustotal.com/gui/file/%s/detection/">'
                           'VirusTotal</a><p>%s</p>' % (value, html.escape(value)))
            else:
                self._send(200, '<div class="alert-danger">The requested file does not exist.</div>'
                           '<a href="https://www.virustotal.com/gui/file/%s/detection/">VirusTotal</a>' % quote(value, safe=""))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
