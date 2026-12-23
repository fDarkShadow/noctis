#!/usr/bin/env python3
"""OneUptime mock: /workflow/docs/ (CVE-2026-30958), manual workflow run (CVE-2026-35053), SMS test (CVE-2026-34758)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("ONEUPTIME_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        doc = "This trigger lets you start the workflow with the incoming HTTP request.\n"
        prefix = "/workflow/docs/"
        run = "/workflow/manual/run/"
        if MODE != "other" and self.path.startswith(run):
            error = "Workflow not found" if MODE == "vuln" else "Project ID is required"
            return self._send(400, json.dumps({"error": error}, separators=(",", ":")), "application/json")
        if MODE == "other" or not self.path.startswith(prefix):
            return self._send(404, "Not Found")
        name = unquote(self.path[len(prefix):])
        if MODE != "vuln":
            name = name.rsplit("/", 1)[-1]
        # A proxy that rejects every encoded slash in front of a fixed release must not look vulnerable.
        if MODE == "slashblock" and "%2F" in self.path:
            return self._send(404, "Not Found")
        if ".." in name.split("/"):
            return self._send(403, "Forbidden")
        if name == "Webhook.md":
            return self._send(200, doc, "text/markdown")
        self._send(404, "Not Found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "other" or self.path != "/notification/sms/test":
            return self._send(404, "Not Found")
        if MODE != "vuln":
            message = "Authentication required. Please log in to access this resource."
            return self._send(401, json.dumps({"message": message}), "application/json")
        try:
            config = str(json.loads(raw)["callSMSConfigId"])
        except (ValueError, KeyError, TypeError):
            config = ""
        message = "call and sms config not found for id" + config
        return self._send(400, json.dumps({"message": message}), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
