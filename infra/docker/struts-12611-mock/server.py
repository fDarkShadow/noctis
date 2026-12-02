#!/usr/bin/env python3
# Mock for CVE-2017-12611 (Apache Struts2 S2-053 — Freemarker tag OGNL
# injection RCE). Detection target of OpenVAS NASL
# 2017/apache/gb_struts_s2-053_active.nasl and the Nuclei template
# CVE-2017-12611.
#
# Every mode serves a Struts2 app whose Freemarker view renders the request's
# `name` / `redirectUri` parameter in a hidden tag (HTML-escaped), on /,
# /index.action and /hello.action.
#
# vuln:         the tag uses an unintentional expression, so the parameter value
#               is evaluated as OGNL. The mock emulates the two expressions the
#               feed sends:
#                 - %{(A*B)}                        -> renders <A*B>
#                 - the S2-053 sandbox-bypass chain (DEFAULT_MEMBER_ACCESS,
#                   OgnlUtil excluded packages/classes cleared, ProcessBuilder,
#                   IOUtils.toString) running {'echo','<WORD>'+(C*D)}
#                                                   -> renders "<WORD><C*D>\n"
#               Any other value is rendered literally.
# vuln_noexec:  (container_env) the arithmetic is evaluated but the exec chain is
#               not (e.g. a SecurityManager) — the feed's QoD-75 branch.
# vuln_windows: (container_env) Windows host: only
#               {'cmd.exe','/c','echo <WORD>'+(C*D)} runs; a bare 'echo' is not
#               an executable there.
# patched:      no evaluation — the submitted value is always rendered literally
#               (HTML-escaped), so neither the product nor the echo output appear.
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("STRUTS_12611_MODE", "patched")
VULN_MODE = MODE in ("vuln", "vuln_noexec", "vuln_windows")
EXEC_ENABLED = MODE in ("vuln", "vuln_windows")
WINDOWS = MODE == "vuln_windows"

ARITH_RE = re.compile(r"^%\{\((\d+)\*(\d+)\)\}$")
if WINDOWS:
    CMD_RE = re.compile(r"ProcessBuilder\(\{'cmd\.exe','/c','echo (\w+)'\+\((\d+)\*(\d+)\)\}\)")
else:
    CMD_RE = re.compile(r"ProcessBuilder\(\{'echo','(\w+)'\+\((\d+)\*(\d+)\)\}\)")
CHAIN_MARKERS = (
    "@ognl.OgnlContext@DEFAULT_MEMBER_ACCESS",
    "#_memberAccess?(#_memberAccess=#dm)",
    "getExcludedPackageNames().clear()",
    "getExcludedClasses().clear()",
    "#context.setMemberAccess(#dm)",
    "#p.start()",
    "@org.apache.commons.io.IOUtils@toString(#process.getInputStream())",
)


def evaluate(value):
    """Emulate the OGNL evaluation of the tag's expression literal."""
    v = value.strip()
    m = ARITH_RE.match(v)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if EXEC_ENABLED and v.startswith("%{") and all(k in v for k in CHAIN_MARKERS):
        m = CMD_RE.search(v)
        if m:
            out = "%s%d" % (m.group(1), int(m.group(2)) * int(m.group(3)))
            return out + ("\r\n" if WINDOWS else "\n")
    return value


def page(field, value):
    return (
        "<!DOCTYPE html>\n<html><head><title>S2-053 demo</title></head>\n"
        "<body><h1>Hello</h1>\n<form action=\"hello.action\" method=\"get\">\n"
        '<input type="hidden" name="%s" value="%s" id="%s"/>\n'
        "</form>\n</body></html>\n"
        % (field, html.escape(value, quote=True), field)
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path not in ("/", "/index.action", "/hello.action"):
            self._send(404, "Not found", "text/plain")
            return
        qs = parse_qs(url.query, keep_blank_values=True)
        field = next((f for f in ("redirectUri", "name") if f in qs), "name")
        value = qs[field][0] if field in qs else ""
        if VULN_MODE and value:
            value = evaluate(value)
        self._send(200, page(field, value))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
