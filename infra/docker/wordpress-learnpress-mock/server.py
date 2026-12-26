#!/usr/bin/env python3
"""LearnPress mock for CVE-2026-13765.
Modes (LEARNPRESS_MODE): vuln (4.4.1), noroute (4.4.1 with the REST route unreachable),
patched (4.4.2), other (not WordPress).
CVE-2024-8529 modes: sqli-vuln (4.2.7, computes the extra column), sqli-nocourse (4.2.7, no published course),
sqli-patched (4.2.7.1, column ignored), sqli-echo (quotes the request, not LearnPress)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("LEARNPRESS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _sqli_get(self):
        path = unquote(self.path)
        if MODE == "sqli-echo":
            return self._send(200, "<pre>%s</pre>" % path)
        if path == "/wp-content/plugins/learnpress/readme.txt":
            version = "4.2.7.1" if MODE == "sqli-patched" else "4.2.7"
            return self._send(200, "=== LearnPress - WordPress LMS Plugin ===\nStable tag: %s\n" % version, "text/plain")
        if path.startswith("/wp-json/lp/v1/courses/archive-course?"):
            column = ""
            m = re.search(r"CONCAT\(0x([0-9a-f]+),(\d+)\*(\d+)\) AS nx", path)
            if MODE == "sqli-vuln" and m:
                column = ',"nx":"%s%d"' % (bytes.fromhex(m.group(1)).decode(), int(m.group(2)) * int(m.group(3)))
            courses = "" if MODE == "sqli-nocourse" else '{"ID":"11"%s}' % column
            return self._send(200, '{"status":"success","data":{"courses":[%s]}}' % courses, "application/json")
        return self._send(404, "Not found")

    def do_GET(self):
        if MODE.startswith("sqli-"):
            return self._sqli_get()
        if MODE != "other" and self.path == "/wp-content/plugins/learnpress/readme.txt":
            version = "4.4.2" if MODE == "patched" else "4.4.1"
            self._send(200, "=== LearnPress - WordPress LMS Plugin for Create and Sell Online Courses ===\n"
                            "Stable tag: %s\n" % version, "text/plain")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE in ("vuln", "patched") and self.path == "/wp-json/lp/v1/users/check-answer":
            message = ("Call to a member function is_no_required_enroll() on false" if MODE == "vuln"
                       else "Exception::__construct(): Argument #2 ($code) must be of type int, string given")
            self._send(200, '{"status":"error","message":"%s"}' % message, "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
