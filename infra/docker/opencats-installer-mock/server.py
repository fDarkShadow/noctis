#!/usr/bin/env python3
"""Mock for the OpenCATS installer (CVE-2026-27760). Replies copy those of builds 5a98c41 (vuln) and 3002a29 (fixed).

OC_MODE: vuln (installer open, unfixed), patched (installer open, fixed), locked (unfixed, INSTALL_BLOCK present).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("OC_MODE", "patched")

STEP = (
    "<script type=\"text/javascript\">\nsetActiveStep(2);\nshowTextBlock('databaseConnectivity');\n"
    "document.getElementById('dbname').value = 'cats_dev';\n</script>\n"
)
LOCKED = "<script type=\"text/javascript\">\nsetActiveStep(1);\nshowTextBlock('installLocked');\n</script>\n"


def xml(msg):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n<data>\n    <errorcode>-1</errorcode>\n'
        "    <errormessage>%s</errormessage>\n</data>\n" % msg
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _ajax(self, form):
        url = urlsplit(self.path)
        if url.path != "/ajax.php":
            return self._send(404, "Not Found")
        params = {**parse_qs(url.query), **form}
        f = params.get("f", [""])[0]
        if MODE == "patched" and not f.startswith("install:"):
            return self._send(200, xml("Installer is active. Only installer AJAX actions are allowed."), "text/xml")
        if f == "install:ui":
            if self.command != "POST":
                return self._send(200, "Invalid request.")
            return self._send(200, LOCKED if MODE == "locked" else STEP)
        return self._send(200, xml("Invalid function name."), "text/xml")

    def do_GET(self):
        self._ajax({})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        self._ajax(parse_qs(self.rfile.read(length).decode("latin-1")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
