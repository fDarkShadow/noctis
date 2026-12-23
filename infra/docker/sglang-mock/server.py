#!/usr/bin/env python3
"""SGLang mock: multimodal server (HTTP + ZeroMQ broker) and LLM server.

SGLANG_VERSION overrides the announced version; SGLANG_API_KEY=1 refuses unauthenticated POSTs to
/update_weights_from_tensor (CVE-2026-86793). SGLANG_ADMIN_ONLY=1 sets an administrator key only:
/load_lora_adapter is refused, and /load_lora_adapter_from_tensors is too unless SGLANG_MODE=vuln
(CVE-2026-127222).

SGLANG_MODE:
  vuln     all four flaws
  patched  broker not reachable, upload name reduced to its base name,
           version 0.5.10 and custom logit processors disabled
  no_epd   vulnerable version without encoder disaggregation
  reflect  real identification pages, every POST and broker message reflected
  echo     answers 200 and reflects the request everywhere
  other    another product (404 everywhere)
"""
import json
import os
import pickle
import re
import socketserver
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve

MODE = os.environ.get("SGLANG_MODE", "patched")
VULN = MODE == "vuln"
BROKER_PORT = int(os.environ.get("SGLANG_BROKER_PORT", "81"))


def frame(body, more=False):
    return bytes([1 if more else 0, len(body)]) + body


class Broker(socketserver.BaseRequestHandler):
    """ZMTP 3.0 REP socket, just enough for one request."""

    def handle(self):
        data = b""
        self.request.settimeout(5)
        if MODE == "reflect":
            try:
                for chunk in iter(lambda: self.request.recv(4096), b""):
                    self.request.sendall(chunk)
            except OSError:
                pass
            return
        greeting = b"\xff" + b"\x00" * 8 + b"\x7f\x03\x00NULL" + b"\x00" * 16 + b"\x00" * 32
        try:
            self.request.sendall(greeting)
            while b"\ntR." not in data:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                data += chunk
        except OSError:
            return
        if not (data.startswith(b"\xff") and data[10:16] == b"\x03\x00NULL"
                and b"READY" in data and b"REQ\x01\x00\x00" in data):
            return
        ready = b"\x05READY\x0bSocket-Type\x00\x00\x00\x03REP"
        m = re.search(rb"cbuiltins\neval\n\(Vint\('NOCTIS'\+str\((\d+)\*(\d+)\)\)\ntR\.", data)
        if m:
            product = int(m.group(1)) * int(m.group(2))
            msg = "invalid literal for int() with base 10: 'NOCTIS%d'" % product
        else:
            msg = "invalid load key"
        reply = pickle.dumps({"status": "error", "message": msg})
        self.request.sendall(b"\x04" + bytes([len(ready)]) + ready + frame(b"", True) + frame(reply))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, (dict, list)):
            body = json.dumps(body, separators=(",", ":"))
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, "echo %s %s" % (self.path, self.headers), "text/plain")
        if MODE == "other":
            return self._send(404, {"detail": "Not Found"})
        if self.path == "/models":
            return self._send(200, {
                "model_path": "Qwen/Qwen-Image-Edit", "num_gpus": 1, "task_type": "I2I",
                "dit_precision": "bf16", "vae_precision": "fp32",
            })
        if self.path == "/server_info":
            return self._send(200, {
                "model_path": "Qwen/Qwen2.5-VL-7B-Instruct",
                "enable_custom_logit_processor": VULN,
                "language_only": MODE != "no_epd",
                "encoder_transfer_backend": "zmq_to_scheduler",
                "weight_version": "default",
                "version": os.environ.get("SGLANG_VERSION")
                or ("0.5.9" if VULN or MODE == "no_epd" else "0.5.10"),
            })
        return self._send(404, {"detail": "Not Found"})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if MODE in ("echo", "reflect"):
            return self._send(200, raw, "text/plain")
        if MODE == "other":
            return self._send(404, {"detail": "Not Found"})
        if self.path == "/update_weights_from_tensor":
            if os.environ.get("SGLANG_API_KEY"):
                return self._send(401, {"error": "Unauthorized"})
            if b"serialized_named_tensors" not in raw:
                # Request validation, before anything is deserialized.
                return self._send(400, {"object": "error", "type": "Bad Request", "message":
                                        "[{'type': 'missing', 'loc': ('body', "
                                        "'serialized_named_tensors'), 'msg': 'Field required'}]"})
            return self._send(400, {"success": False, "message": "invalid payload"})
        if self.path in ("/load_lora_adapter", "/load_lora_adapter_from_tensors"):
            return self._lora()
        if self.path == "/v1/images/edits":
            return self._edits(raw)
        if self.path == "/generate":
            return self._generate(raw)
        return self._send(404, {"detail": "Not Found"})

    def _lora(self):
        unguarded = self.path == "/load_lora_adapter_from_tensors" and VULN
        if os.environ.get("SGLANG_ADMIN_ONLY") and not unguarded:
            return self._send(401, {"error": "Unauthorized"})
        fields = ("lora_name", "config_dict", "serialized_named_tensors") \
            if self.path.endswith("_from_tensors") else ("lora_name", "lora_path")
        errors = ", ".join("{'type': 'missing', 'loc': ('body', '%s'), 'msg': 'Field required'}" % f
                           for f in fields)
        return self._send(400, {"object": "error", "type": "Bad Request", "message": "[%s]" % errors})

    def _edits(self, raw):
        m = re.search(rb'name="image"; filename="([^"]*)"', raw)
        if not m:
            return self._send(422, {"detail": "Field 'image' or 'url' is required"})
        name = m.group(1).decode("utf-8", "replace")
        if not VULN:
            name = os.path.basename(name)
        target = os.path.join("inputs/uploads", "4f1d9c2a_0_%s" % name)
        # The mock never writes: it only reproduces the reply.
        if os.path.normpath(target).startswith("../") and "/proc/" in target:
            return self._send(400, {"detail": "Failed to process image source: "
                                    "[Errno 2] No such file or directory: '%s'"
                                    % os.path.dirname(target)})
        return self._send(500, "Internal Server Error", "text/plain")

    def _generate(self, raw):
        try:
            field = json.loads(raw).get("custom_logit_processor")
            code = bytes.fromhex(json.loads(field)["callable"]) if field else b""
        except (ValueError, KeyError, TypeError):
            return self._send(400, {"error": {"message": "invalid request"}})
        if field and not VULN:
            return self._send(400, {"error": {"message": "The server is not configured to "
                                              "enable custom logit processor."}})
        # Like the real scheduler, fail on a processor that is not built on the
        # server's base class. The mock never deserializes: it reads the bytes.
        if code and b".CustomLogitProcessor" not in code:
            return self._send(500, {"error": {"message": "scheduler exception"}})
        m = re.search(rb"o\.__setitem__\(\(slice\(None\), (\d+)\), 0\.0\)", code)
        ids = [int(m.group(1))] * 4 if m else [9707, 11, 358, 1079]
        return self._send(200, {"text": "noctis", "output_ids": ids,
                                "meta_info": {"completion_tokens": 4}})


if __name__ == "__main__":
    if VULN or MODE == "reflect":
        broker = socketserver.ThreadingTCPServer(("0.0.0.0", BROKER_PORT), Broker)
        broker.daemon_threads = True
        threading.Thread(target=broker.serve_forever, daemon=True).start()
    serve(Handler, ThreadingHTTPServer)
