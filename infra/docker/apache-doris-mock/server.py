#!/usr/bin/env python3
"""Apache Doris FE HTTP server (CVE-2026-31377). Modes: vuln, patched, other (not Doris)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("DORIS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/bootstrap":
            if MODE == "other":
                return self._send(200, '{"status":"OK","msg":"Success","queryPort":9030}', "application/json")
            return self._send(200, '{"msg":"success","code":0,"data":{"replayedJournalId":0,"queryPort":0,"rpcPort":0},"count":0}', "application/json")
        if self.path.startswith("/role?"):
            msg, code = ("Unauthorized", 401) if MODE == "patched" else ("Internal Error", 500)
            return self._send(200, f'{{"msg":"{msg}","code":{code},"data":"invalid client host: null:null, request from {self.client_address[0]}","count":0}}', "application/json")
        self._send(404, "Not found")

if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
