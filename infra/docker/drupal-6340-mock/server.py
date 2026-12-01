#!/usr/bin/env python3
"""Drupal 8 REST/HAL unserialize RCE (CVE-2019-6340, SA-CORE-2019-003) mock.

Vuln mode reproduces the vulnerable denormalization path of Drupal 8.6.9 with
the core `rest` module accepting anonymous POST on /node: the HAL+JSON body's
`_links.type.href` must resolve against the site's own base URL, and the
`link[0].options` string is handed to PHP unserialize(). The mock parses that
serialized string the way PHP would (exact `s:<len>:` lengths, the Guzzle
FnStream -> HandlerStack gadget layout) and, when the HandlerStack `stack`
callable is `system`, "runs" the handler string as a shell command.

It does not spawn a shell: it emulates the one command class the feed sends,
`echo <args>`, including shell collapse of an empty command substitution `$()`.
So the response carries `NOCTIS<tok>` only when the request carried
`NOCTIS$()<tok>` in a well-formed gadget — a verbatim echo of the request would
keep the `$()` and not match the feed.

Patched mode (8.6.10+) rejects the non-array link options with a 422 JSON
validation error and never executes anything.
"""
import json
import os
import re
import ssl
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN_MODE = os.environ.get("DRUPAL_MODE", "patched") == "vuln"
# Optional variants (inventory `container_env`):
#   DRUPAL_SHELL=cmd    — Windows host: system() runs cmd.exe instead of sh.
#   DRUPAL_TLS_PROXY=1  — HTTPS terminated by an untrusted reverse proxy:
#                         Drupal builds its links with http:// on both ports.
SHELL = os.environ.get("DRUPAL_SHELL", "sh")
TLS_PROXY = os.environ.get("DRUPAL_TLS_PROXY", "") == "1"

FNSTREAM_PREFIX = (
    'O:24:"GuzzleHttp\\Psr7\\FnStream":2:{s:33:"\x00GuzzleHttp\\Psr7\\FnStream\x00methods";'
    'a:1:{s:5:"close";a:2:{i:0;O:23:"GuzzleHttp\\HandlerStack":3:{'
    's:32:"\x00GuzzleHttp\\HandlerStack\x00handler";s:'
)
STACK_RE = re.compile(
    r'^";s:30:"\x00GuzzleHttp\\HandlerStack\x00stack";a:1:\{i:0;a:1:\{i:0;s:(\d+):"([A-Za-z_]+)";\}\}'
    r's:31:"\x00GuzzleHttp\\HandlerStack\x00cached";b:0;\}i:1;s:7:"resolve";\}\}'
    r's:9:"_fn_close";a:2:\{i:0;r:4;i:1;s:7:"resolve";\}\}$'
)


def parse_gadget(options):
    """Return (callable, handler) if `options` is a well-formed gadget, else None."""
    if not options.startswith(FNSTREAM_PREFIX):
        return None
    rest = options[len(FNSTREAM_PREFIX):]
    m = re.match(r"(\d+):\"", rest)
    if not m:
        return None
    n = int(m.group(1))
    raw = rest[m.end():].encode("utf-8")  # PHP lengths count bytes
    handler = raw[:n].decode("utf-8", "replace")
    tail = raw[n:].decode("utf-8", "replace")
    sm = STACK_RE.match(tail)
    if not sm or int(sm.group(1)) != len(sm.group(2)):
        return None  # PHP unserialize() fails on a length mismatch
    return sm.group(2), handler


def emulate_shell(cmd):
    """Emulate `sh -c` / `cmd.exe /c` for the inert `echo` the feed sends.

    sh drops an empty `$()` and keeps `^`; cmd.exe keeps `$()` and strips the
    `^` escape character. Anything else returns None (not emulated).
    """
    cmd = cmd.strip()
    if not cmd.startswith("echo "):
        return None
    args = cmd[len("echo "):].strip()
    if SHELL == "cmd":
        return re.sub(r"\^(.)", r"\1", args) + "\r\n"
    return args.replace("$()", "") + "\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/hal+json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _base_url(self):
        tls = isinstance(self.connection, ssl.SSLSocket) and not TLS_PROXY
        scheme = "https" if tls else "http"
        return f"{scheme}://{self.headers.get('Host', '')}"

    def do_GET(self):
        if urllib.parse.urlparse(self.path).path == "/":
            self._send(
                200,
                '<html><head><meta name="Generator" content="Drupal 8 (https://www.drupal.org)" /></head><body>Drupal</body></html>',
                ct="text/html; charset=UTF-8",
            )
        else:
            self._send(404, '{"message":"No route found"}', ct="application/json")

    def do_POST(self):
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query)
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length > 0 else b""

        if parsed.path not in ("/node", "/node/") or qs.get("_format", [""])[0] != "hal_json":
            self._send(404, '{"message":"No route found"}', ct="application/json")
            return
        if "application/hal+json" not in self.headers.get("Content-Type", ""):
            self._send(415, '{"message":"No route found that matches \\"Content-Type: '
                       + self.headers.get("Content-Type", "") + '\\""}', ct="application/json")
            return
        try:
            doc = json.loads(raw.decode("utf-8"))
            href = doc["_links"]["type"]["href"]
        except (ValueError, KeyError, TypeError):
            self._send(400, '{"message":"Syntax error"}')
            return

        type_href = self._base_url() + "/rest/type/shortcut/default"
        if href != type_href:
            self._send(422, json.dumps({"message": f"Type {href} does not correspond to an entity on this site."}))
            return

        validation_error = '{"message":"Unprocessable Entity: validation failed.\\nlink.0.options: This value should be of the correct primitive type.\\n"}'
        if not VULN_MODE:
            # 8.6.10+: link options must be an array — never unserialized.
            self._send(422, validation_error)
            return

        options = ""
        try:
            options = doc["link"][0]["options"]
        except (KeyError, IndexError, TypeError):
            pass
        gadget = parse_gadget(options) if isinstance(options, str) else None
        out = ""
        if gadget and gadget[0] == "system":
            out = emulate_shell(gadget[1]) or ""
        # system() output is flushed before Drupal's JSON error envelope.
        self._send(200 if out else 422, out + validation_error)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
