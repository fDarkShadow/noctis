#!/usr/bin/env python3
"""Mock for the AirLive IP camera OS command injections (CVE-2015-2279 cgi_test.cgi,
CVE-2014-8389 wireless_mft with hard-coded credentials) — CORE-2015-0012.

Embedded Boa web server (Server: Boa/0.94.14rc21). The shell is emulated, no real
command runs: `;`/`&`-separated commands, `${IFS}` read as a space, `echo` whose
argument may hold `expr A - B` in backticks and/or `$((A-B))` (integer differences),
`echo ... > /web/html/<f>` writes a file served at /<f>, `rm [-f] /web/html/<f>`.

vuln:            MD-3025 / BU-3026 / BU-2015 — /cgi_test.cgi?write_tan&<rest> runs
                 "/opt/ipnc/info_writer -t <rest> > /dev/null" through system()
                 without authentication; the query is NOT URL-decoded; command
                 output lands in the page after "WRITE_TAN OK, PID=<rest>".
vuln_noexpr:     same, BusyBox without the expr applet (only $((...)) computes).
vuln_short:      same as vuln, but the write_tan value is cut to 10 characters before
                 it is echoed and passed to system() (the advisory's sample echoes a
                 10-character value); only a short command such as `;id&id` runs.
vuln_wl:         WL-2000CAM / POE-200CAM v2 — no cgi_test.cgi (404);
                 /cgi-bin/mft/wireless_mft?ap=<v> accepts Basic manufacture:erutcafunam,
                 URL-decodes the query and runs "... <v>" through the shell; no output
                 in the page.
vuln_wl_noexpr:  same as vuln_wl without the expr applet.
patched:         cgi_test.cgi still echoes "WRITE_TAN OK, PID=<rest>" (query
                 reflection, nothing executed); wireless_mft refuses the hard-coded
                 account (401). Exercises reflection and auth TNs.
Every other path answers 404, like Boa.
"""
import base64
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("AIRLIVE_MODE", "patched")
CGI_TEST_EXEC = MODE in ("vuln", "vuln_noexpr", "vuln_short")
WL_EXEC = MODE in ("vuln_wl", "vuln_wl_noexpr")
HAS_EXPR = MODE in ("vuln", "vuln_wl", "vuln_short")
MFT_AUTH = "Basic " + base64.b64encode(b"manufacture:erutcafunam").decode()

EXPR_RE = re.compile(r"`expr\s+(\d+)\s*-\s*(\d+)`")
ARITH_RE = re.compile(r"\$\(\((\d+)\s*-\s*(\d+)\)\)")
REDIR_RE = re.compile(r"^(.*?)\s*>\s*(/web/html/[A-Za-z0-9_.-]+)\s*$")

FILES = {}
LOCK = threading.Lock()


def run_shell(line):
    """Emulate a BusyBox ash command line; return its stdout."""
    out = []
    for part in re.split(r"[;&]", line.replace("${IFS}", " ")):
        part = part.strip()
        if not part:
            continue
        redir = None
        m = REDIR_RE.match(part)
        if m:
            part, redir = m.group(1).strip(), m.group(2)
        word = part.split()[0]
        if word == "echo":
            arg = part[5:]
            arg = EXPR_RE.sub(lambda m: str(int(m.group(1)) - int(m.group(2))) if HAS_EXPR else "", arg)
            arg = ARITH_RE.sub(lambda m: str(int(m.group(1)) - int(m.group(2))), arg)
            text = arg + "\n"
        elif word == "rm":
            with LOCK:
                for target in part.split()[1:]:
                    if target.startswith("/web/html/"):
                        FILES.pop(target[len("/web/html/"):], None)
            text = ""
        elif word == "id":
            text = "uid=0(root) gid=0(root)\n"
        elif word in ("true", "/opt/ipnc/info_writer", "/opt/ipnc/wireless_mft"):
            text = ""
        else:
            text = "sh: %s: not found\n" % word
        if redir:
            with LOCK:
                FILES[redir[len("/web/html/"):]] = text
        else:
            out.append(text)
    return "".join(out)


class Handler(BaseHTTPRequestHandler):
    server_version = "Boa/0.94.14rc21"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=()):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in extra:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _not_found(self):
        self._send(404, "<HTML><HEAD><TITLE>404 Not Found</TITLE></HEAD>\n"
                        "<BODY><H1>404 Not Found</H1>\nThe requested URL was not found on this server.\n</BODY></HTML>\n")

    def do_GET(self):
        # Raw request target: cgi_test.cgi reads QUERY_STRING undecoded.
        path, _, query = self.path.partition("?")

        if path == "/cgi_test.cgi" and MODE in ("vuln", "vuln_noexpr", "vuln_short", "patched"):
            if not query.startswith("write_tan&"):
                self._send(200, "usage: cgi_test.cgi?write_{mac|pid|msn|tan|hdv}&<value>\n")
                return
            rest = query[len("write_tan&"):]
            if MODE == "vuln_short":
                rest = rest[:10]
            body = "WRITE_TAN OK, PID=%s\n" % rest
            if CGI_TEST_EXEC:
                body += run_shell("/opt/ipnc/info_writer -t " + rest)
            self._send(200, body)
            return

        if path == "/cgi-bin/mft/wireless_mft":
            if not WL_EXEC or self.headers.get("Authorization", "") != MFT_AUTH:
                self._send(401, "<HTML><BODY>401 Unauthorized</BODY></HTML>\n",
                           extra=[("WWW-Authenticate", 'Basic realm="WL-2000CAM"')])
                return
            q = unquote(query)
            ap = q[3:] if q.startswith("ap=") else ""
            run_shell("/opt/ipnc/wireless_mft " + ap)
            self._send(200, "<HTML><BODY>OK</BODY></HTML>\n")
            return

        name = path.lstrip("/")
        with LOCK:
            data = FILES.get(name)
        if data is not None:
            self._send(200, data, ct="text/plain")
            return
        self._not_found()

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)   # HTTP:80 + HTTPS:443 (cert from the base image)
