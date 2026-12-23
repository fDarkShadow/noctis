#!/usr/bin/env python3
# Mock for MLflow CVE-2026-53995 (trace ID validation of the file store). Writes nothing.
# MLFLOW_MODE: vuln (3.17.2 FileStore) | patched (3.18.0 FileStore) | sql (database store).
import base64
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("MLFLOW_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code, obj):
        self._send(code, json.dumps(obj, separators=(",", ":")))

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/api/3.0/mlflow/traces":
            self._json(404, {"detail": "Not Found"})
            return
        info = json.loads(body)["trace"]["trace_info"]
        trace_id = info["trace_id"]
        exp = info["trace_location"]["mlflow_experiment"]["experiment_id"]
        if MODE == "patched" and any(c in "%?#" for c in trace_id):
            self._send(400, json.dumps({"error_code": "INVALID_PARAMETER_VALUE", "message":
                       "Invalid value \"%s\" for parameter 'trace_id' supplied: must not contain '%%', '?', '#' or control characters" % trace_id}))
            return
        msg = "No Experiment with id=%s exists" % exp if MODE == "sql" else "Experiment %s does not exist." % exp
        self._send(404, json.dumps({"error_code": "RESOURCE_DOES_NOT_EXIST", "message": msg}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
