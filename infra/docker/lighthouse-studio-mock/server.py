#!/usr/bin/env python3
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("LIGHTHOUSE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=utf-8", headers=()):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        if ct: self.send_header("Content-Type", ct)
        for k, v in headers: self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            self._send(200, '<html><body><a href="/ExampleSurvey/cgi-bin/ciwweb.pl?studyname=ExampleSurvey">Take the survey</a></body></html>')
            return
        if url.path != "/ExampleSurvey/cgi-bin/ciwweb.pl":
            self._send(404, "Not found")
            return
        values = [v for k, v in parse_qsl(url.query) if k == "hid_Random_ACARAT"]
        first = values[0] if values else "123"

        def evaluate(m):
            return str(int(m.group(1)) * int(m.group(2)))

        directive = r"\[%\s*(\d+)\*(\d+)\s*%\]"
        if MODE == "vuln":                       # no filter at all
            shown = re.sub(directive, evaluate, first)
        elif MODE == "vuln915":                  # 9.15: "[%" defused unless the parameter is repeated
            shown = re.sub(directive, evaluate, first) if len(values) > 1 else first.replace("[%", "[ %")
        elif MODE == "other":                    # reflects the input untouched
            shown = first
        else:                                    # patched
            shown = first.replace("[%", "[ %")
        self._send(200, '<html><body><form><input type="hidden" name="hid_javascript" value="1">'
                        '<input type="hidden" name="hid_Random_ACARAT" value="%s"></form></body></html>'
                        % shown.replace('"', "&quot;").replace("<", "&lt;"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
