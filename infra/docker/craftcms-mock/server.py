#!/usr/bin/env python3
"""Craft CMS mock for CVE-2025-32432 (assets/generate-transform object injection).

Models the real request flow:
  * GET /index.php?p=admin/actions/assets/generate-transform -> 500 CP error page
    ("Request missing required body param") carrying window.Craft's
    "csrfTokenValue", with two Set-Cookie headers (CRAFT_CSRF_TOKEN, then
    CraftSessionId: http_request keeps only the last one, so a feed must read them all).
  * POST: CSRF check (X-CSRF-Token header or CRAFT_CSRF_TOKEN body param + the CSRF
    cookie), else 400 "Unable to verify your data submission.".
  * vuln (Craft 5.6.16 + Yii 2.0.51): an array handle is spread into
    Craft::createObject(); an "as <name>" key whose "class" is a Behavior and whose
    "__class" is GuzzleHttp\\Psr7\\FnStream with _fn_close=phpinfo prints a phpinfo()
    page (headers already sent -> 200), then the 500 error; any other __class -> 500
    "Image transform cannot be created."; a plain array handle -> 404 (no such asset).
  * patched (5.6.17): a non-string handle -> 400 "Invalid transform handle.".
"""
import html
import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

VULN_MODE = os.environ.get("CRAFT_MODE", "patched") == "vuln"

CSRF_COOKIE = "CRAFT_CSRF_TOKEN"
ACTION = "admin/actions/assets/generate-transform"
BEHAVIORS = {
    "craft\\behaviors\\FieldLayoutBehavior",
    "craft\\behaviors\\CustomFieldBehavior",
    "yii\\base\\Behavior",
}


def phpinfo(headers):
    rows = "".join(
        '<tr><td class="e">$_SERVER[\'HTTP_%s\']</td><td class="v">%s</td></tr>\n'
        % (html.escape(k.upper().replace("-", "_")), html.escape(v))
        for k, v in headers.items()
    )
    return (
        '<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "DTD/xhtml1-transitional.dtd">\n'
        "<html xmlns=\"http://www.w3.org/1999/xhtml\"><head>\n"
        "<title>PHP 8.2.28 - phpinfo()</title></head><body><div class=\"center\">\n"
        "<table>\n<tr class=\"h\"><td>\n<h1 class=\"p\">PHP Version 8.2.28</h1>\n</td></tr>\n</table>\n"
        "<h2>PHP Variables</h2>\n<table>\n<tr class=\"h\"><th>Variable</th><th>Value</th></tr>\n"
        + rows
        + "<tr><td class=\"e\">$_SERVER['REQUEST_METHOD']</td><td class=\"v\">POST</td></tr>\n"
        "</table>\n<h2>PHP License</h2>\n</div></body></html>"
    )


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", cookies=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Powered-By", "Craft CMS")
        for c in cookies:
            self.send_header("Set-Cookie", c)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _cookies(self):
        jar = {}
        for part in (self.headers.get("Cookie") or "").split(";"):
            if "=" in part:
                k, v = part.split("=", 1)
                jar[k.strip()] = v.strip()
        return jar

    def _route(self):
        q = parse_qs(urlparse(self.path).query)
        return (q.get("p") or [""])[0]

    def do_GET(self):
        if self._route() == ACTION:
            tok = secrets.token_hex(16)
            page = (
                "<!DOCTYPE html><html lang=\"en-US\"><head><title>Bad Request - Craft CMS</title>"
                "<script>window.Craft = {\"actionTrigger\":\"actions\",\"cpTrigger\":\"admin\","
                "\"csrfTokenName\":\"CRAFT_CSRF_TOKEN\",\"csrfTokenValue\":\"m" + tok + "\"};</script>"
                "</head><body><h1>Bad Request</h1><p>Request missing required body param.</p></body></html>"
            )
            self._send(
                500,  # ServerErrorHttpException wraps the missing-param BadRequest
                page,
                ct="text/html; charset=UTF-8",
                cookies=(
                    "%s=c%s; path=/; HttpOnly" % (CSRF_COOKIE, tok),
                    "CraftSessionId=%s; path=/; HttpOnly" % secrets.token_hex(12),
                ),
            )
        else:
            self._send(200, "<html><title>Craft CMS</title></html>", ct="text/html")

    def do_POST(self):
        if self._route() != ACTION:
            self._send(404, '{"message":"Not Found"}')
            return
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        ctype = (self.headers.get("Content-Type") or "").lower()
        params = {}
        if "json" in ctype:
            try:
                params = json.loads(raw or b"{}")
            except ValueError:
                params = {}
        else:
            params = {k: v[0] for k, v in parse_qs(raw.decode("utf-8", "replace")).items()}
        if not isinstance(params, dict):
            params = {}

        # Yii CSRF validation: masked token "m<tok>" must match cookie "c<tok>"
        sent = self.headers.get("X-CSRF-Token") or params.get(CSRF_COOKIE) or ""
        cookie = self._cookies().get(CSRF_COOKIE, "")
        if not (sent.startswith("m") and cookie.startswith("c") and sent[1:] == cookie[1:] and sent[1:]):
            self._send(400, '{"message":"Unable to verify your data submission."}')
            return

        if "assetId" not in params or "handle" not in params:
            self._send(400, '{"message":"Request missing required body param."}')
            return
        handle = params["handle"]
        if not VULN_MODE and not isinstance(handle, str):
            self._send(400, '{"message":"Invalid transform handle."}')
            return
        if not isinstance(handle, dict):
            self._send(404, '{"message":"Not Found"}')
            return

        for key, value in handle.items():
            if not key.startswith("as ") or not isinstance(value, dict):
                continue
            if value.get("class") not in BEHAVIORS:
                break  # Yii 2.0.51: "Class is not of type yii\base\Behavior"
            cls = value.get("__class", value.get("class"))
            if cls in BEHAVIORS:
                continue  # a real behavior attaches fine
            if cls == "GuzzleHttp\\Psr7\\FnStream" and value.get("_fn_close") == "phpinfo":
                hdrs = {k: v for k, v in self.headers.items()}
                body = phpinfo(hdrs) + '{"message":"Image transform cannot be created."}'
                self._send(200, body, ct="text/html; charset=UTF-8")
                return
            break
        else:
            self._send(404, '{"message":"Not Found"}')
            return
        self._send(500, '{"message":"Image transform cannot be created."}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
