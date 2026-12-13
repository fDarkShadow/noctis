#!/usr/bin/env python3
"""Mock rConfig — CVE-2019-16662 command injection + CVE-2020-10220 SQLi
+ CVE-2020-9425 settings.php credential disclosure.

Vuln mode: a GET to install/lib/ajaxHandlers/ajaxServerSettingsChk.php whose
rootUname parameter contains a `;` shell separator "executes" the injected
command and reflects its output (uid=/gid=). Patched mode: the installer
handler is absent (404).

CVE-2020-10220: GET /commands.inc.php with a `searchColumn` carrying
`<col> UNION ALL SELECT <expr>,NULL--` returns the UNION row rendered as an
id="<value>" attribute in vuln mode. <expr> is evaluated like MySQL would for
the two shapes scanners send: a hex literal `0x<hex>` (OpenVAS) or
`CONCAT(0x<hex>,<int>*<int>)` (noctis). Patched mode whitelists searchColumn,
so the injection is ignored and the result table stays empty.
"""
import os
import re
import ssl
import threading
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("RCONFIG_MODE", "patched") == "vuln"

CMD_OUTPUT = "uid=0(root) gid=0(root) groups=0(root)\n"

UNION_RE = re.compile(r"\s+UNION\s+ALL\s+SELECT\s+(.+),NULL--\s*$", re.I)
HEX_RE = re.compile(r"0x([0-9a-fA-F]+)$")
CONCAT_RE = re.compile(r"CONCAT\(0x([0-9a-fA-F]+),(\d+)\*(\d+)\)$", re.I)


def eval_union_expr(expr):
    """Evaluate the injected SELECT expression the way MySQL would (subset)."""
    expr = expr.strip()
    m = HEX_RE.match(expr)
    if m:
        return bytes.fromhex(m.group(1)).decode("latin-1")
    m = CONCAT_RE.match(expr)
    if m:
        return bytes.fromhex(m.group(1)).decode("latin-1") + str(
            int(m.group(2)) * int(m.group(3)))
    return None


def commands_page(rows):
    trs = "".join(
        f'<tr><td><input type="checkbox" id="{r}" name="checkbox[]"/></td>'
        f"<td>{r}</td></tr>" for r in rows)
    return ("<html><head><title>rConfig - Commands</title></head><body>"
            f'<table id="commandsTable">{trs}</table></body></html>')


SETTINGS_PAGE = (
    "<html><head><title>rConfig - Settings</title></head><body><form>"
    '<input type="text" value="mockuser" id="defaultNodeUsername"/>'
    '<input type="password" value="mockpass1" id="defaultNodePassword"/>'
    '<input type="password" value="mockenable" id="defaultNodeEnable"/>'
    "</form></body></html>")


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
        if parts.path.endswith("/install/lib/ajaxHandlers/ajaxServerSettingsChk.php"):
            if not VULN_MODE:
                self._send(404, "Not Found")
                return
            root_uname = parse_qs(parts.query).get("rootUname", [""])[0]
            # A ; shell separator injects a command whose output is reflected.
            if ";" in root_uname:
                self._send(200, f"Settings check...\n{CMD_OUTPUT}")
            else:
                self._send(200, "Settings check OK")
            return
        elif parts.path.endswith("/settings.php"):
            # CVE-2020-9425: unauthenticated settings page leaks the default
            # node credentials in its form inputs (vuln mode only).
            if VULN_MODE:
                self._send(200, SETTINGS_PAGE)
            else:
                self._send(401, "Login required")
            return
        elif parts.path.endswith("/commands.inc.php"):
            column = parse_qs(parts.query).get("searchColumn", [""])[0]
            rows = []
            m = UNION_RE.search(column)
            if VULN_MODE and m:
                value = eval_union_expr(m.group(1))
                if value is not None:
                    rows.append(value)
            self._send(200, commands_page(rows))
            return
        self._send(404, "Not Found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
