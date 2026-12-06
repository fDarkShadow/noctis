#!/usr/bin/env python3
"""Symantec Web Gateway 5.0.x mock — /spywall/pbcontrol.php command injection (CVE-2012-2953).

The real Spywall API's proxy_file() pastes the `filename` parameter inside
double quotes into an exec() call without filtering, so `x";<cmd>;"` closes the
quoted argument and runs <cmd> as the web server user. Unparameterised, the
endpoint answers the body "0". Fixed in 5.0.3.18.

Modes (SWG_MODE):
  vuln     emulates the injected command and appends its output to the reply.
  blind    emulates the command (sleep, wget/curl callback) but prints nothing.
  reflect  echoes the raw filename back in an error, never executes it (FP trap).
  tarpit   never executes; delays every request whose filename holds `;` by the
           same ~8 s, like a WAF/IPS tarpit (timing FP trap).
  patched  filename that is not [A-Za-z0-9._-] is rejected, nothing runs.

CVE-2012-2957 (/spywall/languageTest.php, `language` include path):
  vuln          serves a canned /etc/passwd when the traversal resolves to it
                (the trailing NUL cuts the script's suffix); any other file gives
                the PHP include warning.
  lfi_honeypot  serves the passwd content whatever `language` holds (FP trap).
  other modes   the script answers 200 without including anything.

Only the commands the noctis feed sends are emulated (echo with $((a+b)),
sleep N, wget/curl to the OOB URL); nothing is passed to a real shell.
"""
import os
import re
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("SWG_MODE", "patched")
PATH = "/spywall/pbcontrol.php"
LANG_PATH = "/spywall/languageTest.php"

PASSWD = ("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
          "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n")

LOGIN = """<html><head><title>Symantec Web Gateway</title></head><body>
<form method="post" action="/spywall/login.php">
Username <input name="USERNAME"> Password <input type="password" name="PASSWORD">
<input type="submit" value="Log In"></form></body></html>
"""


def run_segment(seg, out):
    seg = seg.strip()
    m = re.fullmatch(r"echo\s+(\S*?)\$\(\((\d+)\+(\d+)\)\)(\S*)", seg)
    if m:
        out.append(m.group(1) + str(int(m.group(2)) + int(m.group(3))) + m.group(4))
        return
    m = re.fullmatch(r"echo\s+(.*)", seg)
    if m:
        out.append(m.group(1))
        return
    m = re.fullmatch(r"sleep\s+(\d+)", seg)
    if m:
        time.sleep(min(int(m.group(1)), 15))
        return
    m = re.search(r"\b(?:wget|curl)\b.*?(https?://\S+)", seg)
    if m:
        url = m.group(1).replace("$()", "")
        try:
            urllib.request.urlopen(url, timeout=5).read()
        except Exception:
            pass


def emulate(filename):
    """Mimic exec("/usr/local/bin/proxyfetch \\"$filename\\"").

    Split the command line on `;` outside double quotes; the first segment is
    the vendor's own command, every other one is attacker-controlled.
    """
    line = '/usr/local/bin/proxyfetch "%s"' % filename
    segs = re.findall(r'(?:"[^"]*"|[^;"])+', line)
    out = []
    for seg in segs[1:]:
        # `||` runs the right side only when the left failed: the emulated
        # wget always "succeeds", so keep the first alternative.
        run_segment(seg.split("||")[0], out)
    return out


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
        if parts.path in ("/spywall/login.php", "/"):
            self._send(200, LOGIN)
            return
        if parts.path == LANG_PATH:
            self._language_test(parts)
            return
        if parts.path != PATH:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        params = {}
        for kv in parts.query.split("&"):
            k, _, v = kv.partition("=")
            params[unquote(k)] = unquote(v)
        filename = params.get("filename", "")
        if not filename:
            self._send(200, "0", "text/plain")
            return
        if MODE == "patched":
            if not re.fullmatch(r"[A-Za-z0-9._-]+", filename):
                self._send(200, "0", "text/plain")
                return
            self._send(200, "1", "text/plain")
            return
        if MODE == "tarpit":
            if ";" in filename:
                time.sleep(8)
            self._send(200, "1", "text/plain")
            return
        if MODE == "reflect":
            self._send(200, "Error: cannot proxy file %s" % filename, "text/plain")
            return
        out = emulate(filename)
        if MODE == "blind" or not out:
            self._send(200, "1", "text/plain")
            return
        self._send(200, "1\n" + "\n".join(out) + "\n", "text/plain")

    def _language_test(self, parts):
        params = {}
        for kv in parts.query.split("&"):
            k, _, v = kv.partition("=")
            params[unquote(k)] = unquote(v)
        lang = params.get("language", "")
        if MODE == "lfi_honeypot":
            self._send(200, PASSWD, "text/plain")
            return
        if MODE != "vuln":
            self._send(200, "<html><body>Language test</body></html>")
            return
        # A NUL byte truncates the path (the script appends ".php" otherwise).
        target = lang.split("\x00", 1)[0]
        if "\x00" in lang and os.path.normpath("/spywall/lang/" + target) == "/etc/passwd":
            self._send(200, PASSWD, "text/plain")
            return
        self._send(200, "<br />\n<b>Warning</b>: include(%s.php): failed to open stream: "
                   "No such file or directory in <b>/var/www/html/spywall/languageTest.php</b> "
                   "on line <b>12</b><br />\n" % target.replace("<", ""))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
