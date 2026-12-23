#!/usr/bin/env python3
"""Fireshare (CVE-2026-155389) and Bifrost (CVE-2026-156788).

PRODUCT: fireshare | bifrost | other. MODE: vuln | patched.
Fireshare BUNDLE=cra serves the older bundle layout. Bifrost PROVIDER=none configures no provider,
ENFORCE=on requires a virtual key whatever the release,
ENFORCE=admin rejects anonymous inference like the admin login does, ENFORCE=rewrite answers as a routing rule
that rewrites the model. LAYOUT=old serves the 1.4 interface and release.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

PRODUCT = os.environ.get("PRODUCT", "other")
VULN = os.environ.get("MODE", "patched") == "vuln"
CRA = os.environ.get("BUNDLE") == "cra"
PROVIDER = os.environ.get("PROVIDER", "anthropic")
ADMIN = os.environ.get("ENFORCE") == "admin"
REWRITE = os.environ.get("ENFORCE") == "rewrite"
OLD = os.environ.get("LAYOUT") == "old"
ENFORCE = os.environ.get("ENFORCE") == "on" or not VULN


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if PRODUCT == "fireshare":
            path = "/static/js/main.7d2c9c8b.js" if CRA else "/assets/index-BmefXLiq.js"
            if self.path == "/":
                return self._send(200, '<html><head><meta name="description" content="Self host your media and share '
                                       f'with unique links." /><script type="module" src="{path}"></script></head></html>')
            if self.path == path:
                version = ("1.4.0" if CRA else "1.7.7") if VULN else "1.7.8"
                if CRA:
                    js = f'var e={{REACT_APP_VERSION:"{version}",REACT_APP_NAME:"fireshare"}};'
                else:
                    js = f'w.createElement(uu,{{arrow:!0,title:"Fireshare v{version}",placement:"right"}});'
                return self._send(200, js, "application/javascript")
        if PRODUCT == "bifrost":
            if self.path == "/":
                head = '<script>p("{\\"href\\":\\"https://getbifrost.ai\\"}")</script>' if OLD else "<title>Bifrost</title>"
                return self._send(200, f"<html><head>{head}</head></html>")
            if self.path == "/api/version":
                if OLD:
                    return self._send(200, '"v1.4.20"\n', "application/json")
                return self._send(200, '"v2.2.5"\n' if VULN else '"v2.2.6"\n', "application/json")
        if self.path == "/":
            return self._send(200, "<html><head><title>Another product</title></head></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if PRODUCT != "bifrost" or self.path != "/v1/chat/completions":
            return self._send(404, "Not found")
        provider, _, model = json.loads(body)["model"].partition("/")
        if ADMIN:
            reply = {"error": {"message": "Unauthorized"}}
            code = 401
        elif REWRITE:
            reply = {"choices": [{"message": {"role": "assistant", "content": "n"}}]}
            code = 200
        elif provider != PROVIDER:
            reply = {"is_bifrost_error": False,
                     "error": {"message": f"failed to get config for provider {provider}: not found"},
                     "extra_fields": {"routing_info": {}, "provider": provider}}
            code = 400
        elif ENFORCE:
            reply = {"type": "virtual_key_required", "status_code": 401,
                     "error": {"message": "virtual key is required. Provide a virtual key via the x-bf-vk header."}}
            code = 401
        else:
            reply = {"is_bifrost_error": False, "status_code": 404,
                     "error": {"code": "model_not_found", "message": "The model does not exist"},
                     "extra_fields": {"routing_info": {"provider": provider, "model": model, "key": "k"}}}
            code = 404
        return self._send(code, json.dumps(reply, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
