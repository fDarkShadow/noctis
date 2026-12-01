#!/usr/bin/env python3
# Mock for CVE-2020-17530 (Apache Struts2 S2-061 — forced double OGNL eval RCE).
# Detection target of OpenVAS NASL 2021/apache/gb_struts_s2-061_active.nasl and
# the Nuclei template CVE-2020-17530.
#
# Both modes serve a Struts2 application at the root context whose page renders
# a tag with `id="%{id}"` — i.e. the request's `id` parameter (multipart form
# field or query string) is placed in the tag's id attribute, HTML-escaped.
#
# Vuln mode:    the attribute value is evaluated a second time as OGNL. The mock
#               emulates the two expressions the feed sends:
#                 - %{(A*B)}                  -> renders id="<A*B>"
#                 - the S2-061 sandbox-bypass chain (InstanceManager, BeanMap,
#                   excludedClasses/excludedPackageNames cleared, Execute) whose
#                   #arglist holds "echo <WORD>"+(C*D) or "echo <WORD>"
#                                             -> renders id="<WORD><C*D>\n"
#               Any other value is rendered literally.
# vuln_noexec:  (container_env) arithmetic is double-evaluated but the exec chain
#               is not — the feed's QoD-75 branch.
# vuln_windows: (container_env) Windows host — `echo` is a cmd.exe builtin, so
#               only "cmd /c echo <WORD>"+(C*D) executes; plain "echo" does not.
# All modes answer on /, *.action, *.do, /struts2-showcase/ and /statsreport/.
# Patched mode: no second evaluation — the submitted value is always rendered
#               literally (HTML-escaped), so neither the product nor the echo
#               output can appear.
import html
import os
import re
from email.parser import BytesParser
from email.policy import HTTP
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve   # provided by noctis/py-mock-base

MODE = os.environ.get("STRUTS_17530_MODE", "patched")
# vuln_noexec: double evaluation still happens but the sandbox-bypass chain does
# not execute (Struts 2.5.26-2.5.29 style) — exercises the feed's QoD-75 branch.
# vuln_windows: like vuln, but only `cmd /c echo …` runs (cmd.exe builtin echo).
VULN_MODE = MODE in ("vuln", "vuln_noexec", "vuln_windows")
EXEC_ENABLED = MODE in ("vuln", "vuln_windows")
WINDOWS = MODE == "vuln_windows"

ARITH_RE = re.compile(r"^%\{\((\d+)\*(\d+)\)\}$")
CMD_PREFIX = "cmd /c " if WINDOWS else ""
ECHO_CONCAT_RE = re.compile(
    r'#arglist\.add\("' + re.escape(CMD_PREFIX) + r'echo (\w+)"\+\((\d+)\*(\d+)\)\)')
ECHO_PLAIN_RE = re.compile(r'#arglist\.add\("' + re.escape(CMD_PREFIX) + r'echo (\w+)"\)')
CHAIN_MARKERS = (
    'org.apache.tomcat.InstanceManager',
    'org.apache.commons.collections.BeanMap',
    '"excludedClasses"',
    '"excludedPackageNames"',
    'freemarker.template.utility.Execute',
    '#execute.exec(#arglist)',
)


def second_evaluation(value):
    """Emulate the forced second OGNL evaluation of the id attribute."""
    v = value.strip()
    m = ARITH_RE.match(v)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if EXEC_ENABLED and v.startswith("%{") and all(k in v for k in CHAIN_MARKERS):
        m = ECHO_CONCAT_RE.search(v)
        if m:
            return "%s%d\n" % (m.group(1), int(m.group(2)) * int(m.group(3)))
        m = ECHO_PLAIN_RE.search(v)
        if m:
            return m.group(1) + "\n"
    return value


def page(id_value):
    return (
        "<!DOCTYPE html>\n<html><head><title>Struts2 Application</title></head>\n"
        "<body><h1>Welcome</h1>\n"
        '<a id="%s" href="index.action">Home</a>\n'
        "</body></html>\n" % html.escape(id_value, quote=True)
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

    def _is_app(self, path):
        return (path in ("/", "/struts2-showcase/", "/statsreport/")
                or path.endswith((".action", ".do")))

    def _render(self, id_value):
        if id_value is None:
            id_value = "main"
        elif VULN_MODE:
            id_value = second_evaluation(id_value)
        self._send(200, page(id_value))

    def do_GET(self):
        url = urlsplit(self.path)
        if not self._is_app(url.path):
            self._send(404, "Not found", "text/plain")
            return
        ids = parse_qs(url.query).get("id")
        self._render(ids[0] if ids else None)

    def do_POST(self):
        url = urlsplit(self.path)
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length) if length > 0 else b""
        if not self._is_app(url.path):
            self._send(404, "Not found", "text/plain")
            return
        id_value = None
        ctype = self.headers.get("Content-Type", "")
        if ctype.lower().startswith("multipart/form-data"):
            msg = BytesParser(policy=HTTP).parsebytes(
                b"Content-Type: " + ctype.encode() + b"\r\n\r\n" + raw)
            for part in msg.iter_parts():
                if part.get_param("name", header="content-disposition") == "id":
                    id_value = part.get_payload(decode=True).decode("utf-8", "replace")
                    break
        else:
            ids = parse_qs(raw.decode("utf-8", "replace")).get("id")
            id_value = ids[0] if ids else None
        self._render(id_value)


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
