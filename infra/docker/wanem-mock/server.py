#!/usr/bin/env python3
"""WAN Emulator (WANem) mock — /WANem/result.php `pc` command injection (CVE-2012-10041).

The real result.php runs
    shell_exec("sudo /root/wanalyzer/tcs_wanc_menu.sh $ip 2>&1")
with $ip = $_REQUEST['pc'], unfiltered. It prints the output only when it
splits into exactly 12 comma-separated fields (the WANalyzer result table);
shorter output gives "Remote Host Not Reachable !!", any other field count
"Can't measure!! Please repeat.". WANem has no fixed release.

Modes (WANEM_MODE):
  vuln     emulates the shell command line and renders it like result.php.
  blind    emulates the command line (wget/curl callback) but the page never
           shows the output (as if the WANalyzer output always broke the table).
  reflect  echoes the raw pc value back in an error, never executes it (FP trap).
  patched  pc that is not an IPv4 address is rejected, nothing runs.

WANEM_DIR sets the install directory (default "/WANem"; "" = web root).

Only the commands the noctis feed sends are emulated (the detached vendor
script, echo with $((a+b)), wget/curl to the OOB URL); nothing is passed to a
real shell.
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("WANEM_MODE", "patched")
# Install directory: "/WANem" (the live CD layout) or "" (served at the web root).
BASE = os.environ.get("WANEM_DIR", "/WANem")

TITLE = """<HTML>
<HEAD>
\t<TITLE>Welcome to WANem 2.3</TITLE>
</HEAD>
<BODY>
<a href="about.html" target=WANEM_MAIN><b>About</b></a>
<a href="wanc.html" target=WANEM_MAIN><b>WANalyzer</b></a>
</BODY>
</HTML>
"""

HEAD = """<html><head><title>Results of WANalyzer</title>
</head>
<body bgcolor="#FFE87C">
<center>
<b><font color="blue">RESULTS</font></b>
<br>"""

# What tcs_wanc_menu.sh prints for a reachable host: 12 comma-separated fields.
WANALYZER = ("Bandwidth,94.12 Mbps,Latency,0.05 ms,Jitter,0.01 ms,"
             "Packet Loss,0 %,MTU,1500,Hops,1\n")


def run_segment(seg, out):
    # Drop redirections (the `2>&1` result.php appends, `</dev/null`, ...).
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


def emulate(pc):
    """Mimic sh -c "sudo /root/wanalyzer/tcs_wanc_menu.sh $pc 2>&1"."""
    line = "sudo /root/wanalyzer/tcs_wanc_menu.sh %s 2>&1" % pc
    # Command separators: `;` and a lone `&` (not `&&`, `2>&1`, `>&`).
    segs = re.split(r";|(?<![&>])&(?![&>])", line)
    out = []
    vendor = segs[0]
    # The vendor script prints its table unless its stdout is discarded or
    # it is detached (a detached run's output is gone once the shell exits).
    detached = len(segs) > 1 and line[len(vendor)] == "&"
    if ">/dev/null" not in vendor.replace(" ", "") and not detached:
        if re.search(r"tcs_wanc_menu\.sh\s+\d{1,3}(\.\d{1,3}){3}\b", vendor):
            out.append(WANALYZER)
    for seg in segs[1:]:
        # `||` runs the right side only when the left failed: the emulated
        # wget always "succeeds", so keep the first alternative.
        run_segment(seg.split("||")[0], out)
    return "".join(out)


def render(output):
    """result.php's rendering of the shell_exec() output."""
    body = HEAD
    if len(output) < 5:
        body += "<br><br><b><font color=red>Remote Host Not Reachable !!</font></b>"
    else:
        left = output.split(",")
        if len(left) != 12:
            body += "<br><br><b><font color=red>Can't measure!! Please repeat.</font></b>"
        else:
            body += "<table align=center border=1 cellspacing=1 cellpadding=8>"
            for i in range(0, 12, 2):
                bg = "pink" if i % 4 == 0 else "white"
                body += ("<tr bgcolor=%s><td align=left><font color=blue size=3><b>%s</b></font></td>"
                         "<td align=left><font color=blue size=3><b>%s</b></font></td></tr>"
                         % (bg, left[i], left[i + 1]))
            body += "</table>"
    return body + "\n</body>\n</html>\n"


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

    def _params(self):
        parts = urlsplit(self.path)
        params = parse_qs(parts.query, keep_blank_values=True)
        if self.command == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n).decode("latin-1") if n else ""
            params.update(parse_qs(raw, keep_blank_values=True))
        return parts.path, params

    def do_GET(self):
        path, params = self._params()
        if BASE and path in ("/", BASE, BASE + "/"):
            self.send_response(302)
            self.send_header("Location", BASE + "/index.html")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if path == BASE + "/title.html":
            self._send(200, TITLE)
            return
        if path != BASE + "/result.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        pc = params.get("pc", [""])[0]
        if MODE == "reflect":
            self._send(200, HEAD + "<br><b>Cannot analyse host %s</b></body></html>" % pc)
            return
        if MODE == "patched":
            if not re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", pc):
                self._send(200, render(""))
                return
            self._send(200, render(WANALYZER))
            return
        output = emulate(pc)
        if MODE == "blind":
            output = ""
        self._send(200, render(output))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
