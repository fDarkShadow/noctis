#!/usr/bin/env python3
"""Dragonfly (Ruby gem) mock for CVE-2021-33564 — argument injection via the
`generate` (`g`) job step into ImageMagick convert.

Dragonfly URLs carry a base64-encoded JSON job: <route><job>[/<name>][?sha=…].
Modes (DRAGONFLY_MODE):
  vuln        < 1.4.0, verify_url off, custom route /uploads/dfly/ linked from
              the home page (only found by job-link discovery, not by the
              NASL's `/system…/images/` regex nor the well-known routes).
  vuln_media  < 1.4.0, verify_url off, default Rails route /media/, no job
              link on the home page (only found by the well-known-route fallback).
  patched     1.4.0: verify_url on — a job without a valid sha is rejected
              with 400, and convert arguments are no longer injectable.
"""
import base64
import binascii
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("DRAGONFLY_MODE", "patched")
VULN = MODE in ("vuln", "vuln_media")
ROUTE = "/media/" if MODE == "vuln_media" else "/uploads/dfly/"

FAKE_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
    "app:x:1000:1000::/home/app:/bin/sh\n"
)
FILES = {"/etc/passwd": FAKE_PASSWD}

# A legitimate job: [["f","2021/01/11/banner.jpg"],["p","thumb","750x660#c"]]
LEGIT_JOB = base64.urlsafe_b64encode(
    json.dumps([["f", "2021/01/11/banner.jpg"], ["p", "thumb", "750x660#c"]]).encode()
).decode().rstrip("=")
TINY_JPEG = bytes.fromhex("ffd8ffe000104a46494600010100000100010000ffd9")


def decode_job(segment):
    pad = "=" * (-len(segment) % 4)
    try:
        return json.loads(base64.urlsafe_b64decode(segment + pad).decode())
    except (binascii.Error, ValueError, UnicodeDecodeError):
        return None


def run_vulnerable_generate(job):
    """Emulate Dragonfly < 1.4.0 ImageMagick `generate`: the args string is
    split on whitespace and handed to convert unescaped, so `gray:<file>`
    reads a local file as raw pixels and streams it back."""
    for step in job:
        if isinstance(step, list) and len(step) >= 3 and step[0] == "g" and step[1] == "convert":
            for arg in str(step[2]).split():
                if arg.startswith("gray:"):
                    return FILES.get(arg[len("gray:"):], "").encode() or None
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _home(self):
        img = ""
        if MODE != "vuln_media":
            sha = "" if VULN else "?sha=6f2b1e0c9a8d7e5f"
            img = f'<img src="{ROUTE}{LEGIT_JOB}/banner.jpg{sha}" alt="banner">'
        self._send(200, f"<html><head><title>Acme Rails</title></head><body><h1>Welcome</h1>{img}</body></html>",
                   "text/html; charset=utf-8")

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if path == "/":
            return self._home()
        if not path.startswith(ROUTE):
            return self._send(404, "Not Found")
        segment = path[len(ROUTE):].split("/", 1)[0]
        job = decode_job(segment)
        if not isinstance(job, list):
            return self._send(404, "Not Found")
        if not VULN:
            # Dragonfly 1.4.0: verify_url defaults to true — no valid sha, no job.
            if "sha=" not in url.query:
                return self._send(400, "The url doesn't have a valid sha")
            return self._send(200, TINY_JPEG, "image/jpeg")
        out = run_vulnerable_generate(job)
        if out is not None:
            return self._send(200, out, "application/octet-stream")
        return self._send(200, TINY_JPEG, "image/jpeg")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
