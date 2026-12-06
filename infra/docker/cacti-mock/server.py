#!/usr/bin/env python3
"""Cacti remote_agent.php mock (CVE-2022-46169).

Models Cacti 1.2.22 (vulnerable) and 1.2.23 (fixed) as their source does it:

* remote_client_authorized() resolves the client address — the first valid IP of
  X-Forwarded-For (and the other proxy headers), else REMOTE_ADDR — and accepts it
  when it resolves to the poller hostname ("localhost" for 127.0.0.1). Otherwise:
  "FATAL: You are not authorized to use this service". 1.2.23 still trusts the proxy
  headers by default, so the bypass itself answers on both versions.
* action=polldata: for each local_data_ids[] entry, the poller_item rows of
  (host_id, local_data_id) are polled. A script-server item (action 2) runs
      proc_open("php -q <base>/script_server.php realtime " . $poller_id)
  through /bin/sh, reads one line (the start banner), writes the item's command,
  reads one line (the value), then sends "quit". The value is kept when it is
  numeric or name:value, else "U". Reply: [{"value","rrd_name","local_data_id"}].
  1.2.22 takes poller_id unfiltered (get_nfilter_request_var); 1.2.23 validates it
  as an integer (get_filter_request_var) and prints the "Validation error" page.

The script server is the tiny shell stub /app/script_server.sh (banner, one value
per command line, exit on quit), started through a real /bin/sh exactly as Cacti
does, so the shell semantics of an injected poller_id are the real ones.

CACTI_MODE:
  vuln         1.2.22, host 1 has a script-server item (local_data_id 6, "uptime")
  vuln_noss    1.2.22, no script-server item in the probed range (injection never
               reaches the shell; only the missing poller_id validation shows)
  vuln_noauth  1.2.22, poller hostname is not localhost (bypass refused); the login
               page shows the version
  patched      1.2.23
  echo         generic reflector (200 + the raw request), not Cacti
"""
import html
import json
import os
import re
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs, unquote, unquote_plus

from mocklib import serve

MODE = os.environ.get("CACTI_MODE", "patched")
VERSION = "1.2.23" if MODE == "patched" else "1.2.22"
SCRIPT_SERVER = os.environ.get("CACTI_SCRIPT_SERVER", "/app/script_server.sh")

# poller_item rows: (host_id, local_data_id) -> list of (action, rrd_name, arg1/value)
ITEMS = {
    (1, 1): [(1, "load_1min", "0.12")],
    (1, 2): [(1, "users", "3")],
    (1, 6): [(2, "uptime", "ss_host_uptime.php ss_host_uptime 1")],
    (2, 4): [(1, "proc", "142")],
}
if MODE == "vuln_noss":
    ITEMS = {k: [i for i in v if i[0] != 2] for k, v in ITEMS.items()}

PROXY_HEADERS = ["X-Forwarded-For", "X-Client-IP", "X-Real-IP", "X-ProxyUser-Ip",
                 "CF-Connecting-IP", "True-Client-IP"]
IP_RE = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")

LOGIN_PAGE = (
    "<!DOCTYPE html>\n<html>\n<head>\n\t<title>Login to Cacti</title>\n"
    "\t<script type='text/javascript'>var cactiVersion='%s';</script>\n</head>\n"
    "<body class='loginBody'>\n<div class='loginLeft'></div>\n<div class='loginCenter'>\n"
    "\t<form name='login' method='post' action='index.php'>\n"
    "\t\t<input type='hidden' name='action' value='login'>\n"
    "\t\t<legend>User Login</legend>\n\t</form>\n"
    "\t<div class='versionInfo'>Version %s | (c) 2004-2022 - The Cacti Group</div>\n"
    "</div>\n</body>\n</html>\n"
) % (VERSION, VERSION)


def client_addr(handler):
    for h in PROXY_HEADERS:
        v = handler.headers.get(h, "")
        for ip in v.split(","):
            ip = ip.strip()
            if ip and IP_RE.match(ip):
                return ip
    return handler.client_address[0]


def authorized(handler):
    if MODE == "vuln_noauth":
        return False  # poller hostname is "cacti-01.example", nothing resolves to it
    # gethostbyaddr("127.0.0.1") == "localhost" == poller hostname. The scanner's own
    # address is not trusted here, so that a scan without the header is refused.
    return client_addr(handler) == "127.0.0.1" and any(
        handler.headers.get(h) for h in PROXY_HEADERS)


def is_valid_result(v):
    v = v.strip("'\"\n\r")
    if re.fullmatch(r"[+-]?\d+(\.\d+)?", v) or v == "U":
        return True
    if ":" in v or "!" in v:
        if " " not in v:
            return True
        return v.strip().count(" ") + 1 == v.count(":")
    return bool(re.fullmatch(r"[+-]?\d+(\.\d+)?", re.sub(r"[^0-9,.+-]", "", v)))


def script_server_call(poller_id, command):
    """proc_open(php script_server.php realtime <poller_id>) + exec_poll_php()."""
    p = subprocess.Popen(SCRIPT_SERVER + " realtime " + poller_id, shell=True,
                         stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                         stderr=subprocess.PIPE)
    try:
        p.stdout.readline()                      # $output = fgets($pipes[1], 1024)
        p.stdin.write(command.encode() + b"\r\n")  # exec_poll_php
        p.stdin.flush()
        out = p.stdout.readline().decode("latin-1", "replace")
        if "ERROR" in out:
            out = "U"
        out = out.replace("\n", "").strip()
        p.stdin.write(b"quit\r\n")
        p.stdin.close()
    except (BrokenPipeError, OSError):
        out = "U"
    try:
        p.wait(timeout=10)
    except subprocess.TimeoutExpired:
        p.kill()
    return out if is_valid_result(out) else "U"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _echo(self, body=b""):
        raw = self.requestline + "\r\n" + str(self.headers) + "\r\n" + body.decode("latin-1")
        out = ("<html><body><pre>" + raw + "</pre>\n" + unquote_plus(unquote(raw)) + "\n"
               + html.unescape(raw) + "</body></html>")
        self._send(200, out)

    def _polldata(self, q):
        ldids = [v for k, vs in q.items() if k.startswith("local_data_ids[") for v in vs]
        host_id = q.get("host_id", [""])[0]
        poller_id = q.get("poller_id", [""])[0]
        if not host_id.isdigit():
            return self._send(200, "<table style='width:100%;text-align:center;'><tr><td>"
                              "Validation error for variable host_id with a value of "
                              + html.escape(host_id) + ".  See backtrace below for more "
                              "details.</td></tr></table>")
        if MODE == "patched" and poller_id != "" and not re.fullmatch(r"-?\d+", poller_id):
            return self._send(200, "<table style='width:100%;text-align:center;'><tr><td>"
                              "Validation error for variable poller_id with a value of "
                              + html.escape(poller_id) + ".  See backtrace below for more "
                              "details.</td></tr></table>")
        ret = []
        for ldid in ldids:
            if not ldid.isdigit():
                return self._send(200, "Validation error for variable local_data_id")
            for action, rrd, arg in ITEMS.get((int(host_id), int(ldid)), []):
                if action == 2:
                    value = script_server_call(poller_id, arg)
                else:
                    value = arg
                ret.append({"value": value, "rrd_name": rrd, "local_data_id": ldid})
        self._send(200, json.dumps(ret, separators=(",", ":")), ct="text/html; charset=UTF-8")

    def do_GET(self, body=b""):
        if MODE == "echo":
            return self._echo(body)
        parsed = urlparse(self.path)
        path = parsed.path
        if path.startswith("/cacti/"):
            path = path[len("/cacti"):]
        q = parse_qs(parsed.query, keep_blank_values=True)
        if path == "/remote_agent.php":
            if not authorized(self):
                return self._send(200, "FATAL: You are not authorized to use this service")
            if q.get("action", [""])[0] == "polldata":
                return self._polldata(q)
            return self._send(200, "Unknown Agent Request")
        if path in ("/", "/index.php", "/cacti"):
            return self._send(200, LOGIN_PAGE)
        self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        self.do_GET(self.rfile.read(n) if n else b"")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
