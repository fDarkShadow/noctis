#!/usr/bin/env python3
# Sage DPW Database Monitor. vuln: a-9065.htm answers without a session;
# patched: component removed; catchall: every path returns the same form.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SAGE_DPW_MODE", "patched")

FORM = """<html><head><title>WebSpeed Script</title></head><body>
<form method="post" action="a-9065.htm"><table><tr><td>Tabelle(n)</td><td><input name="tabfields"></td></tr></table>
<input type="checkbox" name="index"> Index-Info <input type="checkbox" name="nulls"> Nullwerte ausblenden
<input type="submit" value="Aktivit&auml;t Anzeigen"></form></body></html>"""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, charset="utf-8"):
        body = body.encode(charset)
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=" + charset)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        monitor = self.path == "/dpw/scripts/cgiip.exe/WService=v8pweb/a-9065.htm"
        if MODE == "catchall" or (MODE == "vuln" and monitor):
            self._send(200, FORM)
        elif MODE == "latin1" and monitor:
            self._send(200, FORM.replace("&auml;", "\u00e4"), "iso-8859-1")
        else:
            self._send(404, "<html><body>WebSpeed: unable to run web object</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
