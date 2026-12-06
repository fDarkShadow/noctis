#!/usr/bin/env python3
"""miniBB mock — CVE-2014-9254 (bb_func_unsub.php `code` blind SQL injection).

Serves the admin login page (bb_admin.php, contains "miniBB" and ">Username<")
and index.php?action=unsubscribe&usrid=..&topic=..&code=.. . In vuln mode the
code value sits inside single quotes in the SQL, so the scanner's
    test' AND (SELECT <n> FROM (SELECT(SLEEP(d)))x) AND 'YIUP'='YIUP
sleeps d seconds once (SLEEP() returns 0: the condition is false, nothing
matches). The page itself never shows a query result.

MINIBB_MODE:
  vuln     injectable
  patched  code is escaped: no delay
  tarpit   not injectable, but a WAF holds every request containing SLEEP for
           the same 9 s
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("MINIBB_MODE", "patched")

SLEEP_RE = re.compile(
    r"^test'\s+AND\s+\(\s*SELECT\s+\d+\s+FROM\s+\(\s*SELECT\s*\(\s*SLEEP\((\d+)\)\s*\)\s*\)\s*\w+\s*\)\s+AND\s+'YIUP'='YIUP$",
    re.I,
)

ADMIN_PAGE = (
    "<html><head><title>miniBB Admin</title></head><body>"
    "<form method=post><table><tr><td>Username</td></tr>"
    "<tr><td>&nbsp;>Username<</td><td><input name=user_usr></td></tr></table></form>"
    "<p>Powered by miniBB</p></body></html>"
)
ADMIN_PAGE = ADMIN_PAGE.replace("&nbsp;>Username<", ">Username<")
UNSUB_PAGE = "<html><body><p>You have been unsubscribed from this topic.</p></body></html>"
BASES = ("", "/minibb", "/forum")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        base = next((b for b in BASES if b and url.path.startswith(b + "/")), "")
        path = url.path[len(base):]
        if path == "/bb_admin.php" and base in ("/minibb", ""):
            return self._send(200, ADMIN_PAGE)
        if path == "/index.php":
            qs = parse_qs(url.query, keep_blank_values=True)
            if qs.get("action") == ["unsubscribe"]:
                code = qs.get("code", [""])[0]
                if MODE == "tarpit" and "sleep" in url.query.lower():
                    time.sleep(9)
                elif MODE == "vuln":
                    m = SLEEP_RE.match(code)
                    if m:
                        time.sleep(int(m.group(1)))
                return self._send(200, UNSUB_PAGE)
        return self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
