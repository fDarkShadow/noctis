#!/usr/bin/env python3
"""Mock BigTree CMS 4.0 RC2 — CVE-2013-4879 PATH_INFO SQL injection.

Vuln mode: /site/index.php/<route> (and /index.php/<route>) with the error-based
duplicate-entry payload answers like BigTree's uncaught sqlfetch() exception, with
the value of the injected expression (random A*B from the request, computed here)
in "Duplicate entry 'NOCT<A*B>1' for key 'group_key'". Patched mode and other
paths: BigTree 404 page. The error page also echoes the query (with the A*B text,
never the product), like the real one.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("BIGTREE_MODE", "patched") == "vuln"
PAYLOAD = re.compile(r"0x4e4f4354%2c(\d+)\*(\d+)%2c", re.I)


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
        raw = self.path
        m = PAYLOAD.search(raw)
        if VULN_MODE and m and raw.split("/index.php", 1)[0] in ("", "/site") and "/index.php/" in raw:
            val = int(m.group(1)) * int(m.group(2))
            self._send(200,
                "<br />\n<b>Fatal error</b>:  Uncaught exception 'Exception' with message "
                "'sqlfetch() called on invalid query resource. The most likely cause is an invalid "
                "sqlquery() call. Last error returned was: <b>Duplicate entry 'NOCT%d1' for key "
                "'group_key'</b> in query &mdash; SELECT * FROM bigtree_route_history WHERE old_route = "
                "''and(select 1 from(select count(*),concat(0x4e4f4354,%s*%s,floor(rand(0)*2))x from "
                "information_schema.tables group by x)a)and''' in /var/www/core/inc/bigtree/sql.php:125\n"
                % (val, m.group(1), m.group(2)))
            return
        self._send(404, "<html><head><title>404</title></head><body>Page not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
