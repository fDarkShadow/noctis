#!/usr/bin/env python3
"""ComfyUI mock: /system_stats, /upload/image, /prompt and /history (CVE-2026-68771). Nothing is unpickled."""
import json
import os
import re
import uuid
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("COMFYUI_MODE", "patched") == "vuln"
TORCH = os.environ.get("COMFYUI_TORCH", "2.5.1+cpu")
VERSION = os.environ.get("COMFYUI_VERSION", "0.23.0" if VULN else "0.26.0")
OTHER = os.environ.get("MOCK_VARIANT") == "other"
SHARDS = {}
HISTORY = {}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, code, obj):
        body = json.dumps(obj).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if OTHER:
            return self._json(200, {"system": {"os": "linux", "version": "0.23.0"}})
        if self.path == "/system_stats":
            return self._json(200, {"system": {"os": "linux", "comfyui_version": VERSION, "pytorch_version": TORCH}})
        if self.path.startswith("/history/"):
            pid = self.path.rsplit("/", 1)[1]
            return self._json(200, {pid: HISTORY[pid]} if pid in HISTORY else {})
        self._json(404, {})

    def do_POST(self):
        data = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if OTHER:
            return self._json(404, {})
        if self.path == "/upload/image":
            sub = re.search(r'name="subfolder"\r\n\r\n([A-Za-z0-9_]+)\r\n', data)
            nums = re.search(r"coperator\ngetitem\n\(\(dcoperator\nmul\n\(I(\d+)\nI(\d+)\ntRtR\.", data)
            if not (sub and nums and 'filename="shard_0000.pkl"' in data and "\r\noutput\r\n" in data):
                return self._json(400, {})
            SHARDS[sub.group(1)] = int(nums.group(1)) * int(nums.group(2))
            return self._json(200, {"name": "shard_0000.pkl", "subfolder": sub.group(1), "type": "output"})
        if self.path == "/prompt":
            folder = json.loads(data)["prompt"]["1"]["inputs"]["folder_name"]
            if folder not in SHARDS:
                return self._json(400, {"error": "unknown folder"})
            pid = str(uuid.uuid4())
            # torch < 2.6 without weights_only unpickles freely; anything else rejects the global
            if VERSION < "0.26" and TORCH < "2.6":
                error = {"exception_type": "KeyError", "exception_message": "%d\n" % SHARDS[folder]}
            else:
                error = {"exception_type": "_pickle.UnpicklingError",
                         "exception_message": "Weights only load failed. Unsupported global: GLOBAL operator.getitem"}
            error["node_type"] = "LoadTrainingDataset"
            HISTORY[pid] = {"status": {"status_str": "error", "completed": False,
                                       "messages": [["execution_error", error]]}}
            return self._json(200, {"prompt_id": pid, "number": 0, "node_errors": {}})
        self._json(404, {})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
