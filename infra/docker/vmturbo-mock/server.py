#!/usr/bin/env python3
# Mock for VMTurbo Operations Manager /cgi-bin/vmtadmin.cgi — CVE-2014-5073
# unauthenticated OS command injection through the fileDate parameter of a
# callType=DOWN request.
#
# Env VMTURBO_MODE:
#   vuln     release 4.6 build 28013. callType=DOWN&actionType=CFGBACKUP
#            streams the in-memory /tmp/vmtbackup.zip, THEN runs fileDate
#            through the simulated shell (so only a second request shows what
#            an injected `echo ... > /tmp/vmtbackup.zip` wrote — the reason the
#            reference check sends its request twice).
#   blind    same version and execution, but the download always streams the
#            fixed backup archive (only the OOB callback, or the version, can
#            tell it is vulnerable).
#   reflect  fixed build; rejects a non-numeric fileDate and echoes it back
#            verbatim (the marker sum must never appear).
#   patched  (default) release 4.6 build 28657; a non-numeric fileDate is
#            rejected, the download streams the fixed backup archive.
#
# The "shell" is a tiny simulator: it resolves $((a+b)) arithmetic and ''
# quote pairs inside backticks and honours only
# `echo <text> > /tmp/vmtbackup.zip` (stores the text in memory) and
# `curl|wget ... http://<url>` (fetches the URL = OOB callback). No
# subprocess / os.system / exec / eval / disk I/O.
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("VMTURBO_MODE", "patched")
CGI = "/cgi-bin/vmtadmin.cgi"
BACKUP = b"PK\x03\x04\x14\x00\x00\x00\x08\x00vmtconfig/topology.cfg\x00" + b"\x00" * 32
VULN_BUILD = MODE in ("vuln", "blind")
VERSIONS = ("vmtbuild:28013,vmtrelease:4.6,vmtbits:64,osbits:64\n" if VULN_BUILD
            else "vmtbuild:28657,vmtrelease:4.6,vmtbits:64,osbits:64\n")

STATE = {"backup": BACKUP}


def _run_cmd(cmd):
    cmd = cmd.strip()
    m = re.fullmatch(r"echo\s+(.*?)\s*>\s*/tmp/vmtbackup\.zip", cmd)
    if m:
        STATE["backup"] = (m.group(1) + "\n").encode()
        return
    if cmd.startswith(("curl ", "wget ")):
        m = re.search(r"http://[^\s\"']+", cmd)
        if m:
            try:
                urllib.request.urlopen(m.group(0), timeout=5).read()
            except Exception:
                pass


def sh_backticks(value):
    for inner in re.findall(r"`([^`]*)`", value):
        inner = inner.replace("''", "")
        inner = re.sub(r"\$\(\(\s*(\d+)\s*\+\s*(\d+)\s*\)\)",
                       lambda m: str(int(m.group(1)) + int(m.group(2))), inner)
        # `a || b` runs b only when a failed; the simulated curl always succeeds.
        _run_cmd(inner.split("||")[0])


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path != CGI:
            self._send(404, "<html><body>404 Not Found</body></html>\n", "text/html")
            return
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        call, action = q.get("callType"), q.get("actionType")
        if call == "ACTION" and action == "VERSIONS":
            self._send(200, VERSIONS)
            return
        if call == "DOWN" and action == "CFGBACKUP":
            date = q.get("fileDate", "")
            if MODE in ("vuln", "blind"):
                body = STATE["backup"] if MODE == "vuln" else BACKUP
                self._send(200, body, "application/zip")
                if date:
                    sh_backticks(date)
                return
            if date and not re.fullmatch(r"[0-9_-]{1,32}", date):
                if MODE == "reflect":
                    self._send(200, "Invalid fileDate: " + date + "\n")
                else:
                    self._send(400, "Invalid fileDate\n")
                return
            self._send(200, BACKUP, "application/zip")
            return
        self._send(200, "ERROR: unknown callType\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
