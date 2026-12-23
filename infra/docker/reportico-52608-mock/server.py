#!/usr/bin/env python3
"""Reportico Web (CVE-2026-52608). vuln: design mode accepts custom code and runs it (header only, simulated).
patched: design mode refused, later version. nodesign: 8.1.0 with design mode refused (version only). other: not Reportico."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("REPORTICO_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(n).decode(errors="replace")

    SESSION = "noctismocksession0001_reportico"
    code = {}

    def do_GET(self):
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        if MODE == "other":
            return self._send(200, "<html><title>Reports</title><body>Version 8.1.0</body></html>")
        if u.path == "/index.php":
            version = "8.2.0" if MODE == "patched" else "8.1.0"
            return self._send(200, '<div class="smallbanner">Version <a href="http://www.reportico.org/" target="_blank">'
                                   f'{version}</a></div><h1>Reportico Administration Page</h1>')
        if u.path == "/run.php":
            mode = q.get("execute_mode", [""])[0]
            if mode == "MAINTAIN" and MODE == "vuln":
                return self._send(200, f"<input type='hidden' name='reportico_session_name' value='{self.SESSION}' />"
                                       '<textarea name="set_mainquerform_PreExecuteCode">NONE</textarea>')
            if mode == "EXECUTE" and MODE == "vuln":
                code = self.code.get(q.get("reportico_session_name", [""])[0], "")
                headers = []
                if code == 'header("X-Noctis: ".(31337*4919));':
                    headers = [("X-Noctis", str(31337 * 4919))]
                return self._send(200, "<table></table>", headers=headers)
            return self._send(200, "Report Maintenance Mode Disallowed")
        self._send(404, "Not found")

    def do_POST(self):
        body = parse_qs(self._body())
        q = parse_qs(urlsplit(self.path).query)
        if MODE == "vuln" and "submit_mainquerform_SET" in body:
            self.code[q.get("reportico_session_name", [""])[0]] = body.get("set_mainquerform_PreExecuteCode", [""])[0]
            return self._send(200, "<html></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
