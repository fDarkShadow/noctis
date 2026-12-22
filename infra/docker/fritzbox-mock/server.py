#!/usr/bin/env python3
"""Mock for AVM FRITZ!Box — consumers:
  CVE-2024-54767  //juis_boxinfo.xml info disclosure
                  (OpenVAS NASL 2025/avm/gb_fritz_box_info_discl_vuln_nov24_active.nasl, GPL-2.0-only)
  CVE-2014-9727   /cgi-bin/webcm var:lang shell injection
                  (OpenVAS NASL 2014/gb_avm_fritz_box_02_14_remote.nasl, GPL-2.0-only)

FRITZBOX_MODE:
  vuln          both bugs; webcm runs the injected commands (echo with $((a+b)),
                allcfgconv -o FILE, cat FILE, rm -f FILE) like busybox sh
  vuln_noarith  webcm injection only, but `echo` does not expand $((...))
                — exercises the CVE-2014-9727 feed's config-read fallback
  patched       //juis_boxinfo.xml 404; webcm only reflects var:lang as text
  sid_nopass    /login_sid.lua hands out a valid SID without credentials
                (consumer: avm-fritzbox-default-no-password)
  sid_default   /login_sid.lua challenge/response accepts the password 1234
  sid_strong    /login_sid.lua challenge/response accepts only a non-default
                password; the box answers like a patched one elsewhere
"""
import hashlib, os, re, ssl, secrets, threading
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FRITZBOX_MODE", "patched")
VULN_MODE = MODE == "vuln"
WEBCM_VULN = MODE in ("vuln", "vuln_noarith")
WEBCM_ARITH = MODE == "vuln"
SID_PASSWORD = {"sid_default": "1234", "sid_strong": "Zq9!x7Lm"}.get(MODE)
SID_MODE = MODE in ("sid_nopass", "sid_default", "sid_strong")
_challenge = ["00000000"]

# Fake ar7.cfg excerpt as `allcfgconv -C ar7 -c` prints it. The password is a
# canary: the feed must never copy it into a finding.
AR7_CFG = """/*
 * /var/flash/ar7.cfg
 */
ar7cfg {
        mode = dsldmode_router;
}
servercfg {
        hostname = "fritz.box";
}
websrv {
        port = 80;
        secureport = 443;
}
webui {
        username = "admin";
        password = "NOCTIS_CANARY_SECRET";
        expert_mode = no;
}
"""

_files = {}
_lock = threading.Lock()


def run_webcm(value):
    """Busybox-sh-like evaluation of `<lang>&cmd1&&cmd2...`."""
    out = []
    for cmd in re.split(r"\s*&&?\s*", value):
        argv = cmd.split()
        if not argv:
            continue
        if argv[0] == "echo":
            text = cmd.split(None, 1)[1] if len(argv) > 1 else ""
            if WEBCM_ARITH:
                text = re.sub(r"\$\(\((\d+)\+(\d+)\)\)",
                              lambda m: str(int(m.group(1)) + int(m.group(2))), text)
            out.append(text + "\n")
        elif argv[0] == "allcfgconv" and "-o" in argv:
            i = argv.index("-o")
            if i + 1 < len(argv):
                with _lock:
                    _files[argv[i + 1]] = AR7_CFG
        elif argv[0] == "cat" and len(argv) > 1:
            with _lock:
                out.append(_files.get(argv[1], ""))
        elif argv[0] == "rm":
            with _lock:
                for f in argv[1:]:
                    _files.pop(f, None)
    return "".join(out)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        return self.rfile.read(n).decode("utf-8", "replace") if n else ""

    def _session_info(self, sid):
        _challenge[0] = secrets.token_hex(4)
        xml = ('<?xml version="1.0" encoding="utf-8"?><SessionInfo><SID>%s</SID>'
               '<Challenge>%s</Challenge><BlockTime>0</BlockTime><Users></Users></SessionInfo>'
               % (sid, _challenge[0]))
        self._send(200, xml, ct="text/xml")

    def _login_sid(self, query):
        if MODE == "sid_nopass":
            self._session_info("a1b2c3d4e5f60718")
            return
        q = dict(p.split("=", 1) for p in query.split("&") if "=" in p)
        if q.get("logout") == "1":
            self._session_info("0000000000000000")
            return
        resp = q.get("response", "")
        chal = _challenge[0]
        want = chal + "-" + hashlib.md5(
            (chal + "-" + SID_PASSWORD).encode("utf-16-le")).hexdigest()
        self._session_info("a1b2c3d4e5f60718" if resp == want else "0000000000000000")

    def do_GET(self):
        path0 = self.path.split("?", 1)[0]
        if SID_MODE and path0 == "/login_sid.lua":
            self._login_sid(self.path.split("?", 1)[1] if "?" in self.path else "")
            return
        if VULN_MODE and self.path in ("//juis_boxinfo.xml", "/juis_boxinfo.xml"):
            xml = ('<?xml version="1.0"?>\n'
                   '<j:BoxInfo xmlns:j="http://jason.avm.de/updatecheck/">'
                   '<j:Name>FRITZ!Box 7530 AX</j:Name>'
                   '<j:FirmwareVersion>7.59</j:FirmwareVersion>'
                   '<j:Serial>001A2B3C4D5E</j:Serial>'
                   '<j:UpdateConfig>3</j:UpdateConfig>'
                   '</j:BoxInfo>')
            self._send(200, xml, ct="text/xml")
        elif self.path.startswith("/cgi-bin/webcm?"):
            query = self.path.split("?", 1)[1]
            lang = ""
            for part in query.split("&"):
                if part.startswith("var:lang="):
                    lang = unquote(part[len("var:lang="):])
            page = ("<html><head><title>FRITZ!Box</title></head><body>"
                    "<p>Sprache: %s</p></body></html>" % lang.replace("<", "&lt;"))
            if WEBCM_VULN and "&" in lang:
                page = run_webcm(lang.split("&", 1)[1]) + page
            self._send(200, page, ct="text/html")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
