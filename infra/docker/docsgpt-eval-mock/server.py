#!/usr/bin/env python3
# Mock of the DocsGPT API around /api/remote (CVE-2025-0868).
# DOCSGPT_EVAL_MODE: vuln (0.12.0) | patched (0.13.0: json.loads, tool routes) | old (0.8.0: no API key routes)
#                    | remote-client (vuln, "/" greeting) | method-not-allowed (every path answers 405)
import json, os, re, uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs
from mocklib import serve

MODE = os.environ.get("DOCSGPT_EVAL_MODE", "patched")
JOBS = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _not_allowed(self):
        self._send(405, '{"message": "The method is not allowed for the requested URL."}')

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if MODE == "method-not-allowed":
            return self._not_allowed()
        if path == "/":
            if MODE == "remote-client":
                return self._send(200, "Welcome to DocsGPT Backend!", "text/html")
            return self._send(302, "Redirecting...", "text/html", [("Location", "http://localhost:5173")])
        routes = ["/api/remote"]
        if MODE != "old":
            routes.append("/api/delete_api_key")
        if MODE == "patched":
            routes.append("/api/create_tool")
        if path in routes:
            return self._not_allowed()
        if path == "/api/task_status":
            job = JOBS.get(parse_qs(query).get("task_id", [""])[0])
            if job:
                return self._send(200, json.dumps(job))
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace"))
        if MODE == "method-not-allowed":
            return self._not_allowed()
        if self.path != "/api/remote" or not all(k in form for k in ("user", "source", "name", "data")):
            return self._send(404, "Not found", "text/plain")
        tid = str(uuid.uuid4())
        m = re.search(r"'noctis': (\d+)\*(\d+)\}", form["data"][0])
        if MODE != "patched" and form["source"][0] == "reddit" and m:
            JOBS[tid] = {"result": {"noctis": int(m[1]) * int(m[2])}, "status": "NOCTIS"}
        else:
            JOBS[tid] = {"result": {"error": "Invalid JSON input"}, "status": "FAILURE"}
        self._send(200, json.dumps({"success": True, "task_id": tid}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
