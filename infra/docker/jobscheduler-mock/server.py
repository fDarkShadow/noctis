#!/usr/bin/env python3
"""SOS JobScheduler mock — XXE in engine-cpp (CVE-2014-5392).

JOBSCHEDULER_MODE  vuln (default): the GUI page carries ">JobScheduler<" and engine-cpp resolves a SYSTEM
                                   entity, answering with the Windows file-not-found error;
                   vuln_posix: same with the POSIX "No such file or directory" wording;
                   patched: engine-cpp refuses a DOCTYPE ("DOCTYPE is disallowed");
                   nogui: engine-cpp vulnerable-looking but no JobScheduler GUI (gate must stop it).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("JOBSCHEDULER_MODE", "patched")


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

    def do_GET(self):
        if self.path.split("?")[0] == "/operations_gui/" and MODE != "nogui":
            return self._send(200, "<html><head><title>JobScheduler</title></head><body><h1>Operations GUI</h1><div>>JobScheduler<</div></body></html>")
        self._send(404, "Not found")

    def do_POST(self):
        if self.path != "/engine-cpp/":
            return self._send(404, "Not found")
        n = int(self.headers.get("Content-Length", "0") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        if "<!DOCTYPE" not in body:
            return self._send(200, "<spooler><answer><state/></answer></spooler>", "text/xml")
        if MODE in ("vuln", "nogui"):
            return self._send(200, '<spooler><answer><ERROR code="XMLRPC-1" text="The system cannot find the file specified."/></answer></spooler>', "text/xml")
        if MODE == "vuln_posix":
            return self._send(200, '<spooler><answer><ERROR code="ERRNO-2" text="No such file or directory"/></answer></spooler>', "text/xml")
        self._send(400, '<spooler><answer><ERROR text="DOCTYPE is disallowed when the feature http://apache.org/xml/features/disallow-doctype-decl is set to true."/></answer></spooler>', "text/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
