#!/usr/bin/env python3
"""AnythingLLM /api/setup-complete CVE-2024-6842: vuln (keys set), vuln_nokeys, patched, other."""
import os
import json
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ANYTHINGLLM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/api/setup-complete" or MODE == "other":
            return self._send(404, '{"error":"Not found"}', "application/json")
        settings = {"RequiresAuth": False, "AuthToken": False, "MultiUserMode": False, "OpenAiKey": True,
                    "AgentGoogleSearchEngineId": None, "AgentGoogleSearchEngineKey": None,
                    "AgentSerperApiKey": None, "AgentBingSearchApiKey": None, "AgentSerplyApiKey": None}
        if MODE == "vuln":
            settings["AgentSerperApiKey"] = "lab-placeholder-key"
        if MODE == "patched":
            settings["AgentSerperApiKey"] = True
            settings["AgentSearXNGApiUrl"] = None
        self._send(200, json.dumps({"results": settings}, separators=(",", ":")), "application/json; charset=utf-8")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
