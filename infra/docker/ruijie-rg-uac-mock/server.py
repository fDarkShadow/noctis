#!/usr/bin/env python3
import os, re, time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit
from mocklib import serve

MODE = os.environ.get("RGUAC_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == "/":
            title = "Login" if MODE == "other" else "RG-UAC\u767b\u5f55\u9875\u9762"
            self._send(200, f"<html><head><meta charset=utf-8><title>{title}</title></head></html>")
            return
        if url.path != "/view/systemConfig/management/nmc_sync.php":
            self._send(404, "Not found")
            return
        q = dict(p.split("=", 1) for p in url.query.split("&") if "=" in p)
        cmd = unquote(q.get("template_path", "")).strip("|").split("|")[0]
        if MODE == "slow":
            time.sleep(8)
        elif MODE in ("vuln", "blind", "other"):
            m = re.fullmatch(r"sleep (\d+)", cmd)
            if m:
                time.sleep(min(int(m.group(1)), 10))
            m = re.fullmatch(r"echo NOCTIS\$\(\((\d+)\*(\d+)\)\)", cmd)
            if m and MODE != "blind":
                self._send(200, f"NOCTIS{int(m.group(1)) * int(m.group(2))}\nOK")
                return
        if MODE in ("vuln", "oob"):
            m = re.fullmatch(r"curl -k (http\S+)", cmd)
            if m:
                urllib.request.urlopen(m.group(1), timeout=5).read()
        self._send(200, "OK")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
