#!/usr/bin/env python3
"""DeepAudit default configuration mock (CVE-2026-129877).

DEEPAUDIT_MODE
  vuln      the server's keys and token are in the reply
  patched   the same fields, empty
  nokeys    vulnerable layout with nothing configured
  other     another product answering a JSON with filled key fields
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("DEEPAUDIT_MODE", "patched")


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

    def do_GET(self):
        keys = ["geminiApiKey", "openaiApiKey", "claudeApiKey", "llmApiKey"]
        llm = {"llmProvider": "openai", "ollamaBaseUrl": "http://localhost:11434/v1", **dict.fromkeys(keys, "")}
        other = {"githubToken": "", "gitlabToken": "", "maxAnalyzeFiles": 40, "outputLanguage": "en-US"}
        if MODE == "vuln":
            llm["openaiApiKey"] = "sk-noctis-mock-not-a-real-key"
            other["githubToken"] = "ghp_noctisMockNotARealToken"
        if self.path != "/api/v1/config/defaults":
            self._send(404, '{"detail":"Not Found"}')
        elif MODE == "other":
            self._send(200, '{"openaiApiKey":"sk-noctis-mock-not-a-real-key"}')
        else:
            self._send(200, json.dumps({"llmConfig": llm, "otherConfig": other}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
