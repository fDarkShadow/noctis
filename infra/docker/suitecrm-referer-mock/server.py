#!/usr/bin/env python3
# SuiteCRM login page and the XSRF warning of checkHTTPReferer(): raw host before 7.14.7, escaped after.
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SUITECRM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if MODE == "vuln_subdir":
            if not path.startswith("/legacy/"):
                return self._send(404, "Not found")
            path = path.removeprefix("/legacy")
        if path != "/index.php":
            return self._send(404, "Not found")
        # "other" is SugarCRM CE: same warning page, no SuiteCRM on its login page
        product = "SugarCRM" if MODE == "other" else "SuiteCRM"
        action = parse_qs(url.query).get("action", [""])[0]
        referer = self.headers.get("Referer", "")
        if action == "LoggedOut" and referer:
            # PHP parse_url(): the host ends at the first "/"
            host = referer.split("//", 1)[-1].split("/", 1)[0]
            if MODE == "patched":
                host = html.escape(host)
            return self._send(200, "<div align='center'>\n<h3 style='color:red'>Possible Cross Site Request Forgery (XSRF) Attack Detected</h3>\n"
                                   f"<h3>{host}</h3>\n</div>\n")
        self._send(200, f"<html><head><title>{product} - Open Source CRM</title></head><body>{product} login</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
