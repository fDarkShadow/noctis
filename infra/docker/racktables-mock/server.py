#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN = os.environ.get("RACKTABLES_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")

EXISTS = "Your configuration file exists and seems to hold necessary data already.<br>"
FRESH = "There seems to be no existing installation here, let's set one up now.<br>"
FORM = "<input type=hidden name=save_config value=1>\n<h3>Server-side MySQL setup of the database:</h3>"
READONLY = "The /var/www/inc/secret.php file is not writable by web-server. Make sure it is."
HIJACK = '<h2 class=trerror>Error: installer hijacking detected!</h2>(The <tt>secret.php</tt> file already has contents.)'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        query = parse_qs(url.query)
        prefix = "/racktables" if VARIANT == "subdir" else ""
        step = query.get("step", ["1"])[0]
        if url.path != prefix + "/index.php" or query.get("module") != ["installer"] or step not in ("1", "3"):
            return self._send(404, "Not Found")
        if step == "1":
            text = FRESH if VARIANT == "fresh" else EXISTS
        elif VARIANT == "readonly":
            text = READONLY
        elif VULN or VARIANT == "fresh":
            text = FORM
        else:
            text = HIJACK
        title = f"RackTables installation: step {step} of 7"
        self._send(200, f"<html><head><title>{title}</title></head><body><center><h1>{title}</h1>"
                        f"<p></p><form method=post>\n{text}</form></center></body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
