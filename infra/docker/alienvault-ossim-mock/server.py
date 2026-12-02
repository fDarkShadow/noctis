#!/usr/bin/env python3
"""AlienVault OSSIM av-centerd mock — unauthenticated root command injection over
SOAP (OpenVAS NVT 2014/gb_ossim_67999.nasl, CVE-2014-3804 / CVE-2014-3805,
ZDI-14-202).

av-centerd is a SOAP::Lite daemon (TCP 40007, SSL) answering POST /av-centerd.
In OSSIM <= 4.6.1, AV/CC/Util#update_system_info_debian_package pastes its fifth
argument (c-gensym11) into a backtick shell command and returns the output in
the SOAP reply. OSSIM 4.7.0 validates the argument and runs nothing.

OSSIM_MODE
  vuln       c-gensym11 is run by the shell simulator; its stdout is returned
             in the SOAP result.
  vuln_blind the command runs but the reply carries no output (a build/method
             that does not return it): only the OOB branch can confirm it.
  patched    nothing is executed; the reply is a SOAP fault that reflects the
             raw argument — a reflector, to prove the in-band proof needs real
             shell arithmetic.

The shell simulator honours exactly four inert commands, after splitting on `;`:
  echo <word>                 -> prints <word>
  expr <a> + <b>              -> prints a+b
  wget/curl ... http://<url>  -> fetches the URL ('' collapsed, like sh)
No subprocess / os.system / eval / file I/O.
"""
import html
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("OSSIM_MODE", "patched")
EXEC = MODE in ("vuln", "vuln_blind")
ECHO_OUT = MODE == "vuln"

METHOD = "update_system_info_debian_package"
ARG = re.compile(r"<c-gensym11[^>]*>(.*?)</c-gensym11>", re.S)
ECHO = re.compile(r"^echo (\w+)$")
EXPR = re.compile(r"^expr (\d+) \+ (\d+)$")
URL = re.compile(r"http://\S+")
ENV_OPEN = ('<?xml version="1.0" encoding="UTF-8"?><soap:Envelope '
            'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" '
            'xmlns:soapenc="http://schemas.xmlsoap.org/soap/encoding/" '
            'xmlns:xsd="http://www.w3.org/2001/XMLSchema" '
            'soap:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/" '
            'xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>')
ENV_CLOSE = "</soap:Body></soap:Envelope>"


def _fetch(url):
    try:
        urllib.request.urlopen(url, timeout=5).read()
    except Exception:
        pass


def _shell(line):
    """Run `line` as /bin/sh would for the emulated commands; return stdout."""
    out = []
    for cmd in line.split(";"):
        cmd = cmd.strip()
        m = ECHO.match(cmd)
        if m:
            out.append(m.group(1) + "\n")
            continue
        m = EXPR.match(cmd)
        if m:
            out.append("%d\n" % (int(m.group(1)) + int(m.group(2))))
            continue
        if cmd.startswith(("wget ", "curl ")):
            u = URL.search(cmd)
            if u:
                _fetch(u.group(0).replace("''", ""))
    return "".join(out)


class Handler(BaseHTTPRequestHandler):
    server_version = "libwww-perl-daemon/6.01"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("SOAPServer", "SOAP::Lite/Perl/0.714")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _fault(self, msg):
        self._send(500, ENV_OPEN + "<soap:Fault><faultcode>soap:Client</faultcode>"
                   "<faultstring>" + html.escape(msg) + "</faultstring></soap:Fault>"
                   + ENV_CLOSE)

    def do_GET(self):
        if self.path == "/av-centerd":
            return self._fault("Application failed during request deserialization: "
                               "no element found")
        self._send(404, "<html><body><h1>404 Not Found</h1></body></html>\n", "text/html")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(n).decode("utf-8", "replace")
        if self.path != "/av-centerd":
            return self._send(404, "<html><body><h1>404 Not Found</h1></body></html>\n",
                              "text/html")
        action = (self.headers.get("SOAPAction") or "").strip('"')
        m = ARG.search(body)
        if action != "AV/CC/Util#" + METHOD or not m:
            return self._fault("Failed to access class (AV/CC/Util)")
        arg = html.unescape(m.group(1))
        if not EXEC:
            # 4.7.0: argument validated, nothing run; the fault echoes it back.
            return self._fault("Invalid parameter: " + arg)
        # `dpkg -l ... $arg` in backticks; result returned as the SOAP string.
        out = _shell("dpkg -l alienvault-center " + arg)
        result = out if ECHO_OUT else ""
        self._send(200, ENV_OPEN + "<" + METHOD + "Response xmlns=\"AV/CC/Util\">"
                   "<s-gensym3 xsi:type=\"xsd:string\">" + html.escape(result)
                   + "</s-gensym3></" + METHOD + "Response>" + ENV_CLOSE)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
