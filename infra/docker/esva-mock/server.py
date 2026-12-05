#!/usr/bin/env python3
"""E-Mail Security Virtual Appliance (ESVA) mock — /cgi-bin/learn-msg.cgi
`id` command injection (CVE-2012-10046).

learn-msg.cgi builds a shell command line from the unfiltered id parameter
(the advisories inject `|<cmd>;`) and prints the command output, followed by
a meta refresh to /learned.html (what the Metasploit module checks for).

Modes (ESVA_MODE):
  vuln     emulates the shell command line and prints its output.
  blind    emulates the command line (wget/curl callback) but prints nothing.
  reflect  echoes the raw id value back in an error, never executes it (FP trap).
  patched  id that is not a quarantine message id is rejected, nothing runs.

Only the commands the noctis feed sends are emulated (echo with $((a+b)),
wget/curl to the OOB URL); nothing is passed to a real shell.
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("ESVA_MODE", "patched")

RELEASED = """<html><head>
<title>--=ESVA=-- Message released from quarantine</title>
</head><body><p>Message released from quarantine.</p></body></html>
"""

LEARNED_TAIL = ('<html><head><meta http-equiv="refresh" content="0;URL=/learned.html">'
                "</head><body></body></html>\n")

SALEARN = "Learned tokens from 1 message(s) (1 message(s) examined)\n"


def run_segment(seg, out):
    seg = re.sub(r"\s*\d?(?:>&\d|[<>]\s*/dev/null)", "", seg).strip()
    m = re.fullmatch(r"echo\s+(\S*?)\$\(\((\d+)\+(\d+)\)\)(\S*)", seg)
    if m:
        out.append(m.group(1) + str(int(m.group(2)) + int(m.group(3))) + m.group(4) + "\n")
        return
    m = re.fullmatch(r"echo\s+(.*)", seg)
    if m:
        out.append(m.group(1) + "\n")
        return
    m = re.search(r"\b(?:wget|curl)\b.*?(https?://\S+)", seg)
    if m:
        url = m.group(1).replace("$()", "")
        try:
            urllib.request.urlopen(url, timeout=5).read()
        except Exception:
            pass


def emulate(msg_id):
    """Mimic sh -c "sa-learn --spam /var/spool/MailScanner/quarantine/$id 2>&1"."""
    line = "sa-learn --spam /var/spool/MailScanner/quarantine/%s 2>&1" % msg_id
    segs = re.split(r";", line)
    out = []
    for seg in segs:
        # A pipeline prints only its last stage; `||` keeps the first
        # alternative (the emulated wget always "succeeds").
        stages = [s for s in re.split(r"(?<!\|)\|(?!\|)", seg)]
        last = stages[-1].split("||")[0]
        if "sa-learn" in last:
            if re.search(r"quarantine/[0-9A-Za-z.]+\s", last):
                out.append(SALEARN)
            continue
        run_segment(last, out)
    return "".join(out)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        params = parse_qs(parts.query, keep_blank_values=True)
        if parts.path == "/released.html":
            self._send(200, RELEASED)
            return
        if parts.path != "/cgi-bin/learn-msg.cgi":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        msg_id = params.get("id", [""])[0]
        if MODE == "reflect":
            self._send(200, "<html><body>Unknown message id %s</body></html>" % msg_id)
            return
        if MODE == "patched":
            if not re.fullmatch(r"[0-9A-Za-z.]+", msg_id):
                self._send(200, "<html><body>Invalid message id</body></html>")
                return
            self._send(200, SALEARN + LEARNED_TAIL)
            return
        output = emulate(msg_id)
        if MODE == "blind":
            output = ""
        self._send(200, output + LEARNED_TAIL)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
