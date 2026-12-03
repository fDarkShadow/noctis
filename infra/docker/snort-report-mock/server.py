#!/usr/bin/env python3
# Mock for Snort Report < 1.3.2 — CVE-2011-10017 unauthenticated OS command
# injection through the `target` GET parameter of nmap.php / nbtscan.php.
#
# Env:
#   SNORTREPORT_MODE    vuln | patched (default patched)
#   SNORTREPORT_DIR     install dir, default "/snortreport" ("" = web root)
#   SNORTREPORT_SCRIPTS comma list of the injectable scripts that exist,
#                       default "nmap.php,nbtscan.php"
#
# vuln    — `target` is spliced into a simulated `nmap -v <target>` /
#           `nbtscan <target>` shell line; `;` separates commands. A tiny shell
#           simulator resolves $((a+b)) arithmetic and honours only `echo`.
#           Output lines are printed with <BR> like the real page.
# patched — `target` is quoted as one argument (escapeshellarg): nmap /
#           nbtscan fail to resolve it and the page echoes the literal value
#           (so the feed must not key on reflection).
#
# No subprocess / os.system / exec / eval / disk I/O.
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN_MODE = os.environ.get("SNORTREPORT_MODE", "patched") == "vuln"
BASE = os.environ.get("SNORTREPORT_DIR", "/snortreport").rstrip("/")
SCRIPTS = [s.strip() for s in os.environ.get(
    "SNORTREPORT_SCRIPTS", "nmap.php,nbtscan.php").split(",") if s.strip()]

TOOL = {
    "nmap.php": ("nmap -v", "Nmap scan"),
    "nbtscan.php": ("nbtscan", "NBTScan"),
}


def tool_run(tool, arg):
    arg = arg.strip()
    if not arg:
        if tool.startswith("nmap"):
            return ["Starting Nmap 5.21 ( http://nmap.org )",
                    "WARNING: No targets were specified, so 0 hosts scanned.",
                    "Nmap done: 0 IP addresses (0 hosts up) scanned"]
        return ["Usage: nbtscan [-v] [-d] [-e] [-l] [-t timeout] scan_range"]
    return ["Failed to resolve given hostname/IP: %s." % arg]


def sim_shell(line):
    """Run a `;`-separated command line; only echo is honoured."""
    out = []
    line = re.sub(r"\$\(\(\s*(\d+)\s*\+\s*(\d+)\s*\)\)",
                  lambda m: str(int(m.group(1)) + int(m.group(2))), line)
    for cmd in line.split(";"):
        cmd = cmd.strip()
        if cmd.startswith("nmap") or cmd.startswith("nbtscan"):
            prog = "nmap -v" if cmd.startswith("nmap") else "nbtscan"
            out += tool_run(prog, cmd[len(prog):])
        elif cmd == "echo" or cmd.startswith("echo "):
            out.append(cmd[4:].strip())
    return out


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        script = None
        for s in SCRIPTS:
            if u.path == BASE + "/" + s:
                script = s
        if u.path in (BASE + "/", BASE + "/index.php"):
            self._send(200, "<html><head><title>Snort Report</title></head>"
                       "<body><h1>Snort Report</h1></body></html>\n")
            return
        if script is None:
            self._send(404, "<html><body>Not Found</body></html>\n")
            return
        target = parse_qs(u.query, keep_blank_values=True).get("target", [""])[0]
        prog, title = TOOL[script]
        if VULN_MODE:
            lines = sim_shell(prog + " " + target)
        else:
            lines = tool_run(prog, "'" + target.replace("'", "'\\''") + "'")
        body = ("<html><head><title>Snort Report - %s</title></head><body>\n"
                "<h2>%s of %s</h2>\n" % (title, title, html.escape(target)))
        body += "".join(html.escape(l) + "<BR>\n" for l in lines)
        body += "</body></html>\n"
        self._send(200, body)

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
