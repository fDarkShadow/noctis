#!/usr/bin/env python3
import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

# vuln: DeepResearch before 0.4.0, every route open. patched: 0.4.0 operator password on every route.
# other: another FastAPI application with an /export route. catchall: every path answers the health document.
MODE = os.environ.get("DEEPRESEARCH_MODE", "patched")
HEALTH = {"status": "ok", "agent_ready": True, "session_count": 0}
MISSING = {"detail": [{"type": "missing", "loc": ["query", "session_id"], "msg": "Field required", "input": None}]}

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json", headers=None):
        if isinstance(body, (dict, list)): body = json.dumps(body, separators=(",", ":"))
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items(): self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "patched":
            self._send(401, {"detail": "Authentication required"}, headers={"WWW-Authenticate": 'Basic realm="DeepResearch"'})
        elif MODE == "catchall":
            self._send(200, HEALTH)
        elif path == "/health":
            self._send(200, HEALTH if MODE == "vuln" else {"status": "ok"})
        elif path == "/export/pdf":
            self._send(422, MISSING)
        else:
            self._send(404, {"detail": "Not Found"})

if __name__ == "__main__":
    serve(Handler, HTTPServer)
