#!/usr/bin/env python3
"""Drupalgeddon2 (CVE-2018-7600) mock.

Reproduces both public exploitation paths of the Form API property injection:

* Drupal 8 — ``POST /user/register?element_parents=account/mail/%23value&
  ajax_form=1&_wrapper_format=drupal_ajax`` with ``mail[#post_render][]=passthru``
  and ``mail[#markup]=<cmd>``: passthru prints the command's stdout ahead of the
  AJAX JSON reply.
* Drupal 7 — ``POST /?q=user/password&name[#post_render][]=passthru&
  name[#markup]=<cmd>`` caches the form state and returns the form with its
  ``form_build_id``; ``POST /?q=file/ajax/name/%23value/<form_build_id>`` renders
  the cached element and runs the callback.

The mock runs no shell: it evaluates the one command class the feed sends,
``echo NOCTIS$((A*B))XN``, the way /bin/sh would (arithmetic expansion), so the
reply carries the computed product exactly as a real target's does.

DRUPAL_MODE:
  vuln     both paths vulnerable (Drupal 8 reply first)
  vuln7    Drupal 7 only (user/register is a 404, as on a Drupal 7 site)
  patched  both paths answer like 8.5.1 / 7.58: no callback runs
  echo     not Drupal: answers 200 to everything and quotes the raw request in
           the body (debug page / WAF block page / honeypot) — a true negative
"""
import json
import os
import re
import secrets
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("DRUPAL_MODE", "patched")
D8_VULN = MODE == "vuln"
D7_VULN = MODE in ("vuln", "vuln7")
ECHO = MODE == "echo"

# form_build_id -> injected #markup command (Drupal 7 form cache)
FORM_CACHE = {}


def _emulate_command(cmd):
    """stdout of `cmd` under /bin/sh, for `echo <word>` with $((a*b)) / $((a+b))."""
    cmd = cmd.strip()
    if not cmd.startswith("echo "):
        return ""
    word = cmd[len("echo "):].strip()

    def arith(m):
        a, op, b = int(m.group(1)), m.group(2), int(m.group(3))
        return str(a * b if op == "*" else a + b)

    return re.sub(r"\$\(\((\d+)\s*([*+])\s*(\d+)\)\)", arith, word) + "\n"


def _injection(fields, name):
    post_render = fields.get(name + "[#post_render][]", [""])[0]
    markup = fields.get(name + "[#markup]", [""])[0]
    return markup if post_render in ("passthru", "exec", "system") and markup else None


USER_PASS_FORM = (
    '<html><head><meta name="Generator" content="Drupal 7 (http://drupal.org)" /></head><body>'
    '<form action="/?q=user/password" method="post" id="user-pass" accept-charset="UTF-8"><div>'
    '<input type="text" id="edit-name" name="name" value="" size="60" maxlength="254" class="form-text required" />'
    '<input type="hidden" name="form_build_id" value="{fbid}" />'
    '<input type="hidden" name="form_id" value="user_pass" />'
    '<input type="submit" id="edit-submit" name="op" value="E-mail new password" class="form-submit" />'
    "</div></form></body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length) if length > 0 else b""

    def _echo(self, body=b""):
        raw = self.requestline + "\r\n" + str(self.headers) + "\r\n" + body.decode("latin-1")
        decoded = urllib.parse.unquote_plus(urllib.parse.unquote(raw))
        self._send(200, "<html><body><pre>" + raw + "</pre>\n" + decoded + "</body></html>", ct="text/html")

    def do_GET(self):
        if ECHO:
            self._echo()
            return
        parsed = urllib.parse.urlparse(self.path)
        if parsed.path == "/":
            self._send(200, '<html><head><meta name="Generator" content="Drupal 8" /></head><body>Drupal</body></html>', ct="text/html")
        else:
            self._send(404, '{"message":"Not Found"}')

    def do_POST(self):
        body_raw = self._read_body()
        if ECHO:
            self._echo(body_raw)
            return
        parsed = urllib.parse.urlparse(self.path)
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)
        fields = urllib.parse.parse_qs(body_raw.decode("utf-8", "replace"), keep_blank_values=True)
        q = qs.get("q", [""])[0]

        # ── Drupal 8 user/register AJAX rebuild ──
        if parsed.path == "/user/register" and MODE != "vuln7":
            if "element_parents" not in qs or qs.get("_wrapper_format", [""])[0] != "drupal_ajax":
                self._send(200, "<html><body>user register form</body></html>", ct="text/html")
                return
            cmd = _injection(fields, "mail")
            out = _emulate_command(cmd) if (D8_VULN and cmd) else ""
            ajax = [{"command": "insert", "method": "replaceWith", "selector": None,
                     "data": '<span class="ajax-new-content"></span>', "settings": None}]
            self._send(200, out + json.dumps(ajax))
            return

        # ── Drupal 7 step 1: user/password caches the (injected) form ──
        if parsed.path == "/" and q == "user/password" and MODE != "echo":
            fbid = "form-" + secrets.token_urlsafe(32)
            FORM_CACHE[fbid] = _injection(qs, "name") if D7_VULN else None
            self._send(200, USER_PASS_FORM.format(fbid=fbid), ct="text/html")
            return

        # ── Drupal 7 step 2: file/ajax rebuild renders the cached element ──
        m = re.match(r"^file/ajax/name/#value/(form-[A-Za-z0-9_-]+)$", q)
        if parsed.path == "/" and m:
            fbid = m.group(1)
            if fbid not in FORM_CACHE or fields.get("form_build_id", [""])[0] != fbid:
                self._send(200, json.dumps([{"command": "alert", "text": "An unrecoverable error occurred."}]))
                return
            cmd = FORM_CACHE.pop(fbid)
            out = _emulate_command(cmd) if cmd else ""
            self._send(200, out + json.dumps([{"command": "insert", "method": "replaceWith", "selector": None, "data": ""}]))
            return

        self._send(404, '{"message":"Not Found"}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
