#!/usr/bin/env python3
import base64, os, re, ssl, threading, time
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("QNAP_QTS_MODE", "patched")
VULN_MODE = MODE == "vuln"
# CVE-2017-6361 only: "vuln_noexec" publishes a pre-fix firmware but does not
# execute the reboot_notice_msg payload (exercises the feed's version fallback).
OLD_FW = MODE in ("vuln", "vuln_noexec")

FW_XML = (
    '<?xml version="1.0" encoding="UTF-8" ?>\n<QDocRoot version="1.0">\n'
    "<doQuick><![CDATA[]]></doQuick>\n<is_booting><![CDATA[0]]></is_booting>\n"
    "<mediaReady><![CDATA[1]]></mediaReady>\n"
    "<firmware>\n<version><![CDATA[{ver}]]></version>\n<number><![CDATA[0]]></number>\n"
    "<build><![CDATA[{build}]]></build>\n<patch><![CDATA[0]]></patch>\n"
    "<buildTime><![CDATA[2017/03/13]]></buildTime>\n</firmware>\n"
    "<model>\n<modelName><![CDATA[TVS-663]]></modelName>\n</model>\n"
    "<authPassed><![CDATA[0]]></authPassed>\n</QDocRoot>\n"
)


def parse_reboot_msg(raw):
    """CVE-2017-6361 message: base64("QNAPVJBD" + 8-digit ts + 16-char cmd +
    4-char payload length + payload). Returns (ts, cmd, payload) or None."""
    try:
        msg = base64.b64decode(raw, validate=True).decode("latin-1")
    except Exception:
        return None
    m = re.fullmatch(r"QNAPVJBD(\d{8})(.{16})([ \d]{4})(.*)", msg, re.S)
    if not m:
        return None
    ts, cmd, ln, payload = m.groups()
    if not ln.strip().isdigit() or int(ln) != len(payload):
        return None
    return int(ts), cmd.strip(), payload


def shell_eval(payload):
    """Very small stand-in for `/bin/sh` on the backtick payload: only the
    `echo X$((a+b))` form the feed sends is evaluated."""
    out = []
    for m in re.finditer(r"echo ([A-Za-z]*)\$\(\((\d+)\+(\d+)\)\)", payload):
        out.append(m.group(1) + str(int(m.group(2)) + int(m.group(3))))
    return "\n" + "\n".join(out) + "\n" if out else ""


# CVE-2023-47218 — the CGI directory (/home/httpd/cgi-bin/quick/) as the injected
# commands see it. Starts with a stale probe file of the old fixed name, so a feed that
# still reads it would fire on the patched image too.
QUICK_FILES = {"noctis47218probe": "uid=0(root) gid=0(root) groups=0(root)\n"}


def quick_shell(body):
    """Stand-in for the shell running quick.cgi's command: evaluates the
    `$(echo -n <b64>|base64 -d|sh)` filename substitution, where the decoded script is
    `echo X$((a+b))>file` or `rm -f file` (relative to the CGI directory)."""
    m = re.search(rb'zczqildp="\$\(echo -n ([A-Za-z0-9+/=]+)\|base64 -d\|sh\)"', body)
    if not m:
        return
    try:
        script = base64.b64decode(m.group(1)).decode()
    except Exception:
        return
    w = re.fullmatch(r"echo ([A-Za-z]*)\$\(\((\d+)\+(\d+)\)\)>([A-Za-z0-9_.-]+)", script)
    if w:
        QUICK_FILES[w.group(4)] = w.group(1) + str(int(w.group(2)) + int(w.group(3))) + "\n"
        return
    r = re.fullmatch(r"rm -f ([A-Za-z0-9_.-]+)", script)
    if r:
        QUICK_FILES.pop(r.group(1), None)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length) if length > 0 else b""

    def _auth_login(self):
        qs = parse_qs(urlsplit(self.path).query)
        ver, build = ("4.2.2", "20161214") if OLD_FW else ("4.2.4", "20170313")
        if "reboot_notice_msg" not in qs:
            self._send(200, FW_XML.format(ver=ver, build=build), "text/xml")
            return
        parsed = parse_reboot_msg(qs["reboot_notice_msg"][0])
        stderr = ""
        if VULN_MODE and parsed:
            ts, cmd, payload = parsed
            # The message must carry a current timestamp (mod 10^8, +/- 10 min).
            now = int(time.time()) % 100000000
            if cmd == "Disconnect" and abs(ts - now) <= 600 and payload.startswith("`"):
                stderr = shell_eval(payload)
        cmd = parsed[1] if parsed else ""
        payload = parsed[2] if parsed else ""
        body = ('<?xml version="1.0" encoding="UTF-8" ?>\n<QDocRoot version="1.0">\n'
                "<command>" + cmd + "</command>\n<payload>" + payload + "</payload>\n</QDocRoot>\n")
        # Advisory transcript: the command's output comes before the CGI's own
        # Content-type header.
        self.wfile.write(b"HTTP/1.0 200 OK\r\nServer: http server 1.0\r\n")
        self.wfile.write(stderr.encode())
        self.wfile.write(("Content-type: text/xml\r\n\r\n" + body).encode())

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/cgi-bin/authLogin.cgi":
            self._auth_login()
        elif path == "/":
            self._send(200, "<html><body><h1>QNAP NAS Login</h1></body></html>", "text/html")
        elif path.startswith("/cgi-bin/quick/") and path[len("/cgi-bin/quick/"):] in QUICK_FILES:
            # CVE-2023-47218: files the injected commands wrote in the CGI directory.
            self._send(200, QUICK_FILES[path[len("/cgi-bin/quick/"):]])
        else:
            self._send(404, "Not found")

    def do_POST(self):
        path = self.path.split("?")[0]
        if path == "/cgi-bin/quick/quick.cgi":
            body = self._read_body()
            if VULN_MODE:
                quick_shell(body)
                self._send(200, '{"code": 200, "full_path_filename success": true}', "application/json")
            else:
                self._send(400, '{"code": 400, "error": "Invalid parameter"}', "application/json")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
