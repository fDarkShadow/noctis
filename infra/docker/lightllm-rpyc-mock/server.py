#!/usr/bin/env python3
"""RPyC get_root reply of LightLLM's nccl control channel (CVE-2026-96560). Raw TCP, no HTTP.

vuln: the root object is _NcclControlService; patched (no nccl channel): another RPyC service answers.
"""
import os
import socketserver

MODE = os.environ.get("LIGHTLLM_MODE", "patched")
PORT = 30000
NAME = {
    "vuln": b"lightllm.server.router.model_infer.mode_backend.pd.nccl_kv_transporter._NcclControlService",
}.get(MODE, b"rpyc.core.service.ClassicService")


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        request = self.request.recv(64)
        if request != bytes.fromhex("000000080012515011531151020a"):
            return
        data = bytes.fromhex("125250115412080e") + bytes([len(NAME)]) + NAME + bytes.fromhex("16096131323936333336")
        self.request.sendall(len(data).to_bytes(4, "big") + b"\x00" + data + b"\n")


class Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True


if __name__ == "__main__":
    Server(("0.0.0.0", PORT), Handler).serve_forever()
