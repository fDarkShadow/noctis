#!/usr/bin/env python3
"""NamelessMC member list query (CVE-2025-54118).

NAMELESS_MODE=vuln|patched. NAMELESS_ECHO=1 is another application that echoes the requested list name.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("NAMELESS_MODE", "patched") == "vuln"
ECHO = os.environ.get("NAMELESS_ECHO") == "1"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        query = parse_qs(urlsplit(self.path).query)
        code, ct = 200, "application/json;charset=utf-8"
        name = query.get("list", [""])[0]
        if query.get("route", [""])[0] != "/queries/member_list":
            code, body, ct = 404, "Not found", "text/plain"
        elif ECHO:
            body = f"Member list '{name}' does not exist"
        elif VULN:
            root = "/var/www/html"
            body = (f"Member list '{name}' does not exist in {root}/modules/Members/classes/MemberListManager.php"
                    f" on line 86\n#0 {root}/modules/Members/queries/member_list.php(22): MemberListManager->getList()\n"
                    "#1 {main}")
        else:
            body = "Fatal error during request"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
