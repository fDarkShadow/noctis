#!/usr/bin/env python3
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# Agent REST API: vuln runs a request with a bare "Basic" header; patched refuses it.
# MOCK_VARIANT=open: no authentication at all (not this flaw).
import json

VULN = os.environ.get("HINEMOS_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
BASE = "/HinemosWeb/api/AgentRestEndpoints/agent"


def fault(status, name):
    return status, json.dumps({"status": status, "message": "x", "exception": "com.clustercontrol.fault." + name,
                               "stack": []})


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
        js = "application/json"
        auth = self.headers.get("Authorization")
        if self.path == BASE + "/healthCheck_forMC":
            self._send(200, "", js)
        elif not self.path.startswith(BASE + "/job/jobInfo_script/"):
            self._send(404, "Not found")
        elif VARIANT == "open" or (auth == "Basic" and VULN):
            self._send(*fault(404, "JobInfoNotFound"), js)
        else:
            self._send(*fault(401, "InvalidUserPass"), js)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
