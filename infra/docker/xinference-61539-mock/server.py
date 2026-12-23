#!/usr/bin/env python3
"""Xinference chat API mock for CVE-2026-61539.

XINFERENCE_MODE: vuln (2.5.0, the Llama 3 tool call is evaluated), patched (2.7.0), nomodel (2.5.0
without a Llama 3 model), safe (unreadable version, tool call parsed as literals only), auth
(every route needs a token), other (another product echoing requests).
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("XINFERENCE_MODE", "patched")
VERSION = {"patched": "2.7.0", "safe": "0+unknown"}.get(MODE, "2.5.0")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = (body if isinstance(body, str) else json.dumps(body, separators=(",", ":"))).encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html>%s full-revisionid</html>" % self.path, "text/html")
        if MODE == "auth":
            return self._send(401, {"detail": "Not authenticated"})
        if self.path == "/v1/cluster/version":
            return self._send(200, {"version": VERSION, "full-revisionid": "0" * 40})
        if self.path == "/v1/models":
            name = "qwen2.5-instruct" if MODE == "nomodel" else "llama-3.1-instruct"
            return self._send(200, {"object": "list", "data": [
                {"id": "my-model-0", "object": "model", "model_type": "LLM",
                 "model_name": name, "model_ability": ["chat", "tools"]}]})
        self._send(404, {"detail": "Not Found"})

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE == "other":
            return self._send(200, "<html>%s</html>" % body.decode("utf-8", "replace"), "text/html")
        if MODE == "auth":
            return self._send(401, {"detail": "Not authenticated"})
        if self.path != "/v1/chat/completions":
            return self._send(404, {"detail": "Not Found"})
        try:
            req = json.loads(body)
            # the mock model repeats the last line of the prompt
            text = req["messages"][-1]["content"].split("\n")[-1]
            tools = req["tools"]
        except (ValueError, KeyError, IndexError, TypeError):
            return self._send(400, {"detail": "bad request"})
        message = {"role": "assistant", "content": text, "tool_calls": []}
        # only the multiplication the test sends is computed, nothing is ever evaluated
        m = re.fullmatch(r'\{"name": "(\w+)", "parameters": \{"value": (\d+)\*(\d+)\}\}', text)
        if m and tools and MODE == "vuln":
            args = json.dumps({"value": int(m.group(2)) * int(m.group(3))})
            message = {"role": "assistant", "content": "", "tool_calls": [
                {"id": "call_1", "type": "function", "function": {"name": m.group(1), "arguments": args}}]}
        self._send(200, {"object": "chat.completion", "choices": [{"index": 0, "message": message}]})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
