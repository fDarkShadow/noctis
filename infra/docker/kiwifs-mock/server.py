#!/usr/bin/env python3
"""KiwiFS with auth=apikey, as 0.19.64 (vuln) and 0.19.65 (patched) answer anonymous requests.

KIWI_MODE:    vuln | patched
KIWI_VARIANT: "" | noauth (auth disabled, so reading is intended) | other (another app that 404s /raw/)
              | unlisted (visibility "unlisted": /raw/ and the file API open on purpose) | branded (custom name)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("KIWI_MODE", "patched") == "vuln"
VARIANT = os.environ.get("KIWI_VARIANT", "")
DENIED = (401, "application/json", '{"error":"invalid API key"}\n')
MISSING = (404, "application/json", '{"error":"not found"}\n')
LLMS = (200, "text/plain; charset=UTF-8", "# KiwiFS\n\n> A markdown knowledge base served by KiwiFS.\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def answer(self, path):
        if VARIANT == "other":
            return DENIED if path.startswith("/api/") else MISSING
        if path == "/api/kiwi/tree":
            return (200, "application/json", "{}") if VARIANT == "noauth" else DENIED
        if path == "/llms.txt":
            if VARIANT == "branded":
                return (200, LLMS[1], "# Team wiki\n\nfetch `/llms-full.txt` to get everything.\n")
            return LLMS
        if path == "/api/kiwi/file":
            return MISSING if VARIANT in ("noauth", "unlisted") else DENIED
        if path.startswith("/raw/"):
            return MISSING if VULN or VARIANT in ("noauth", "unlisted") else DENIED
        return MISSING

    def do_GET(self):
        code, ctype, body = self.answer(self.path.split("?", 1)[0])
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
