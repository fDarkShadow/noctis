#!/usr/bin/env python3
"""eTimeTrackLite Web mock: Admin/DBSettings.aspx (CVE-2025-60291).

ETT_MODE: vuln (form served to anyone), patched (script redirect to the login page), catchall (every page returns
the form). ETT_DB=oracle shows the Oracle form. ETT_ROOT="" serves the application at the web root."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("ETT_MODE", "patched")
ROOT = os.environ.get("ETT_ROOT", "/iclock")
ORACLE = os.environ.get("ETT_DB", "") == "oracle"
BLOCKED = "<script type='text/javascript'>window.parent.location.href='../Default.aspx'</script>"


def field(name):
    return '<input name="Dialog$%s" type="text" id="Dialog_%s" />' % (name, name)


def form():
    if ORACLE:
        legend, names = "Oracle Database Settings", ("txt_OracleDatabaseServer", "txt_OraclleUserName")
    else:
        legend, names = "MS SQL Server Database Settings", ("Txt_DatabaseServer", "Txt_DatabaseCode")
    return "<html><body><form method=\"post\"><fieldset><legend>%s</legend>%s</fieldset></form></body></html>" % (
        legend, "".join(field(n) for n in names))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if MODE == "catchall":
            self._send(200, form())
        elif path == ROOT + "/Admin/DBSettings.aspx":
            self._send(200, form() if MODE == "vuln" else BLOCKED)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
