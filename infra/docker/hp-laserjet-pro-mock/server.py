#!/usr/bin/env python3
"""HP LaserJet Pro Embedded Web Server mock — /dev/save_restore.xml (CVE-2013-4807).

LASERJET_MODE:
  vuln             — settings backup served without login, admin password set
                     (hex text, NUL-padded, as the firmware writes it)
  vuln_nopw        — same backup, no admin password set (all-NUL value)
  patched          — fixed firmware: the backup needs a login (401)
  patched_catchall — a web server answering 200 with the same HTML page for
                     every path; the page quotes the variable name but holds
                     no settings backup
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LASERJET_MODE", "patched")
PASSWORD = b"Noctis#13"

INDEX = (
    "<html><head><title>HP LaserJet Professional P1102w</title></head>"
    "<body><h1>HP LaserJet Professional P1102w</h1>"
    "<a href=\"/SSI/index.htm\">Home</a></body></html>"
)

CATCHALL = (
    "<html><head><title>Printer help</title></head><body>"
    "<p>The variable &lt;name&gt;e_HttpPassword&lt;/name&gt; holds the EWS password.</p>"
    "<pre>&lt;value&gt;</pre></body></html>"
)


def backup_xml(password: bytes) -> str:
    value = (password + b"\x00" * (32 - len(password))).hex().upper()

    def var(name, val):
        return f"<variable>\n<name>{name}</name>\n<value>\n{val}\n</value>\n</variable>\n"

    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n<save_restore>\n'
        + var("e_cloudPrinterID", "00000000000000000000000000000000")
        + var("e_HttpPassword", value)
        + var("e_StatusLog", "0001")
        + var("e_WirelessSSID", "6E6F637469732D6C6162000000000000")
        + "</save_restore>\n"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if MODE == "patched_catchall":
            self._send(200, CATCHALL)
        elif path == "/dev/save_restore.xml":
            if MODE == "vuln":
                self._send(200, backup_xml(PASSWORD), "text/xml")
            elif MODE == "vuln_nopw":
                self._send(200, backup_xml(b""), "text/xml")
            else:
                self._send(401, "<html><body>401 Unauthorized</body></html>",
                           extra={"WWW-Authenticate": 'Basic realm="HP"'})
        elif path in ("/", "/SSI/index.htm"):
            self._send(200, INDEX)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
