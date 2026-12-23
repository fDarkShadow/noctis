#!/usr/bin/env python3
"""Conductor API mock. Modes: vuln (3.22.0, inline script reaches Runtime), patched (3.30.2), other."""
import os
import json
import re
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CONDUCTOR_MODE", "patched")
RUNS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/actuator/info" and MODE != "other":
            version = "3.22.0" if MODE == "vuln" else "3.30.2"
            self._send(200, json.dumps({"build": {"artifact": "conductor-server", "name": "conductor-server",
                                                  "version": version, "group": "org.conductoross"}},
                                       separators=(",", ":")), "application/json")
        elif self.path.startswith("/api/workflow/") and self.path[14:] in RUNS:
            self._send(200, json.dumps(RUNS[self.path[14:]], separators=(",", ":")), "application/json")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/api/workflow" or MODE == "other":
            self._send(404, "Not found")
            return
        task = json.loads(data)["workflowDef"]["tasks"][0]
        expr = task["inputParameters"]["expression"]
        found = re.search(r"exec\('expr (\d+) \+ (\d+)'\)", expr)
        if MODE == "vuln" and found:
            output = {"result": "NOCTIS%dEND" % (int(found[1]) + int(found[2]))}
        else:
            output = {"error": "TypeError: invokeMember (forName) on java.lang.Class failed"}
        run_id = str(uuid.uuid4())
        RUNS[run_id] = {"workflowId": run_id, "input": {"expression": expr}, "tasks": [{"outputData": output}]}
        self._send(200, run_id, "text/plain")

    def do_DELETE(self):
        found = re.fullmatch(r"/api/workflow/([0-9a-f-]{36})/remove\?archiveWorkflow=false", self.path)
        if found and RUNS.pop(found[1], None):
            self._send(200, "")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
