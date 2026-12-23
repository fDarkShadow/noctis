#!/usr/bin/env python3
"""LiteLLM POST /prompts/test (CVE-2026-37004). Replies copied from 1.82.3 (vuln) and 1.83.7 (patched). LITELLM_MODE=auth: master key set; echo: a server that repeats the request."""
import json, os, re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("LITELLM_MODE", "patched")
EXPR = re.compile(r"popen\('echo NOCTIS\$\(\((\d+)\*(\d+)\)\)'\)")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self._send(404, '{"detail":"Not Found"}')

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        if MODE == "echo":
            return self._send(500, json.dumps({"detail": raw}))
        if self.path != "/prompts/test":
            return self._send(404, '{"detail":"Not Found"}')
        if MODE == "auth":
            return self._send(401, '{"error":{"message":"Authentication Error, No api key passed in.","type":"auth_error","code":"401"}}')
        try:
            prompt = json.loads(raw)["dotprompt_content"]
        except (ValueError, KeyError, TypeError):
            return self._send(422, '{"detail":"Invalid request"}')
        found = EXPR.search(prompt)
        # The real route needs a model in the front matter, and only the KeyError of {}.pop() carries the output back.
        if not re.search(r"^---\nmodel: \S+\n---\n", prompt) or "{}.pop(" not in prompt:
            found = None
        if MODE == "vuln" and found:
            value = "NOCTIS%d" % (int(found.group(1)) * int(found.group(2)))
            return self._send(500, json.dumps({"detail": repr(value + "\n")}))
        self._send(500, '{"detail":"access to attribute \'__init__\' of \'type\' object is unsafe."}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
