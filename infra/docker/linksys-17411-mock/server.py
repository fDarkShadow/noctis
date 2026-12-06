#!/usr/bin/env python3
# Mock for the Linksys WVBR0-25 (DirecTV Wireless Video Bridge) web portal —
# CVE-2017-17411 unauthenticated OS command injection through User-Agent.
#
# The real apply.cgi builds `echo "<client ip><user-agent>" | md5sum`, logs it
# as a `config.webui sys_cmd` line, runs it with popen() and the status page
# on "/" prints the log line followed by `ret : <output>` (all on one line).
#
# Env WVBR_MODE:
#   vuln          the User-Agent is spliced into the command run by a "shell";
#                 the output is shown after `ret :`.
#   blind         same execution, but the page never shows the output (only
#                 the wget OOB callback can prove it).
#   strip_reflect not injectable; the logged command shows the User-Agent with
#                 every non-alphanumeric character removed.
#   redirect_root same as vuln, but "/" answers 302 to
#                 /dispatcher.cgi?template=SysInfo.asp, which serves the page.
#   patched       (default, firmware 1.0.41) the User-Agent is shell-escaped:
#                 the command line is logged verbatim, its only output is the
#                 MD5 of the literal string.
#
# The "shell" is a tiny simulator: '#' comments, ';' / '&' / '|' separators,
# double quotes, '' quote pairs, `expr a + b` in backticks, $((a+b)), and only
# echo, expr, md5sum and wget <http-url> (fetches the URL = OOB callback).
# No subprocess / os.system / exec / eval / disk I/O.
import hashlib
import html
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit
from mocklib import serve

MODE = os.environ.get("WVBR_MODE", "patched")

PAGE = ("<html><head><title>WVBR0-25 Wireless Video Bridge</title></head><body>\n"
        "<h2>System Information</h2>\n"
        "<table><tr><td>Model</td><td>WVBR0-25</td></tr>\n"
        "<tr><td>Firmware</td><td>%s</td></tr></table>\n"
        "<h3>System Log</h3>\n<pre>\n%s</pre>\n</body></html>\n")


def _unquote(s):
    return s.replace("''", "").replace('"', "")


def _subst(s):
    s = re.sub(r"\$\(\(\s*(\d+)\s*\+\s*(\d+)\s*\)\)",
               lambda m: str(int(m.group(1)) + int(m.group(2))), s)
    s = re.sub(r"`\s*expr\s+(\d+)\s+\+\s+(\d+)\s*`",
               lambda m: str(int(m.group(1)) + int(m.group(2))), s)
    return _unquote(s)


def _run(cmd, stdin=""):
    cmd = cmd.strip()
    if cmd == "md5sum":
        return hashlib.md5(stdin.encode()).hexdigest() + "  -"
    if cmd == "echo" or cmd.startswith("echo "):
        return _subst(cmd[4:].strip())
    m = re.fullmatch(r"expr\s+(\d+)\s+\+\s+(\d+)", cmd)
    if m:
        return str(int(m.group(1)) + int(m.group(2)))
    if cmd.startswith("wget "):
        m = re.search(r"http://\S+", _subst(cmd))
        if m:
            try:
                urllib.request.urlopen(m.group(0), timeout=5).read()
            except Exception:
                pass
    return ""


def sh_run(line):
    # strip a comment: '#' outside double quotes
    out, inq = [], False
    for i, c in enumerate(line):
        if c == '"':
            inq = not inq
        elif c == "#" and not inq:
            line = line[:i]
            break
    res = []
    for seg in re.split(r"[;&\n]", line):
        data = ""
        for part in seg.split("|"):
            data = _run(part, data)
        if data:
            res.append(data)
    return " ".join(res)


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
        if urlsplit(self.path).path not in ("/", "/dispatcher.cgi"):
            self._send(404, "<html><body>404 Not Found</body></html>\n")
            return
        if MODE == "redirect_root" and urlsplit(self.path).path == "/":
            self.send_response(302)
            self.send_header("Location", "/dispatcher.cgi?template=SysInfo.asp")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        ip = self.client_address[0]
        ua = self.headers.get("User-Agent", "")
        if MODE in ("vuln", "blind", "redirect_root"):
            cmd = 'echo "%s%s" | md5sum' % (ip, ua)
            out = sh_run(cmd)
            fw = "1.0.40"
        elif MODE == "strip_reflect":
            cmd = 'echo "%s%s" | md5sum' % (ip, re.sub(r"[^A-Za-z0-9]", "", ua))
            out = hashlib.md5((ip + re.sub(r"[^A-Za-z0-9]", "", ua)).encode()).hexdigest() + "  -"
            fw = "1.0.41"
        else:
            esc = ua.replace("'", "'\\''")
            cmd = "echo '%s%s' | md5sum" % (ip, esc)
            out = hashlib.md5((ip + ua).encode()).hexdigest() + "  -"
            fw = "1.0.41"
        log = "Dec  4 18:00:00 WVBR0-25 config.webui sys_cmd: %s\n" % cmd
        if MODE != "blind":
            log += "Dec  4 18:00:00 WVBR0-25 config.webui ret : %s\n" % out
        self._send(200, PAGE % (fw, html.escape(log, quote=False)))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
