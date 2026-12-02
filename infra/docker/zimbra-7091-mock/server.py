#!/usr/bin/env python3
"""Inert mock for CVE-2013-7091 (Zimbra /res/ skin parameter LFI).

GET /res/I18nMsg,...,Ajx%20TemplateMsg.js.zgz?v=...&skin=<value>

ZIMBRA_7091_MODE:
  vuln          `skin` containing ../ and terminated by %00 "includes" a file:
                etc/passwd or opt/zimbra/conf/localconfig.xml (fabricated
                contents below — no real file is ever read).
  vuln_noetc    same, but a filter in front rejects "etc/passwd" (403), so only
                the localconfig.xml fallback of the feed can confirm.
  patched       the skin value is validated: traversal is ignored and the
                default message bundle is served.

Like the real servlet, an included file is parsed as java.util.Properties and
rendered as `a.key="value";` / `a["key"]="value";`, and a `.js.zgz` resource is
always gzip-compressed (whatever Accept-Encoding says); `.js` is plain text.

Without the traversal + NUL truncation the vuln modes serve the same default
bundle as the patched mode, so a constant discloser is caught by the TN hosts.
"""
import gzip
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_to_bytes

from mocklib import serve

MODE = os.environ.get("ZIMBRA_7091_MODE", "patched")
VULN = MODE in ("vuln", "vuln_noetc")

RES_PATH = "/res/I18nMsg,AjxMsg,ZMsg,ZmMsg,AjxKeys,ZmKeys,ZdMsg,Ajx%20TemplateMsg.js"
RES_PATH_GZ = RES_PATH + ".zgz"

DEFAULT_BUNDLE = (
    "// Basename: /messages/I18nMsg\n"
    "function I18nMsg(){}\n"
    'I18nMsg["currencyCode"]="USD";\n'
    "// Basename: /messages/AjxMsg\n"
    "function AjxMsg(){}\n"
    'AjxMsg["ok"]="OK";\n'
)

# FABRICATED — the hash is a fake marker used to check the feed redacts it.
FAKE_PASSWD = (
    "root:$6$NOCTISFAKESALT$NOCTISFAKEHASHMUSTNOTLEAK:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "zimbra:x:999:999::/opt/zimbra:/bin/bash\n"
)

# FABRICATED localconfig.xml — values are fake markers that must never leak.
FAKE_LOCALCONFIG = (
    '<?xml version="1.0" encoding="UTF-8"?>\n<localconfig>\n'
    '  <key name="zimbra_server_hostname">\n    <value>mail.example.test</value>\n  </key>\n'
    '  <key name="zimbra_ldap_password">\n    <value>NOCTIS_FAKE_LDAP_SECRET</value>\n  </key>\n'
    '  <key name="mysql_root_password">\n    <value>NOCTIS_FAKE_MYSQL_SECRET</value>\n  </key>\n'
    "</localconfig>\n"
)


_IDENT = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")


def _js(v):
    return v.replace("\\", "\\\\").replace('"', '\\"')


def props2js(text):
    """Render a file the way Props2Js does: java.util.Properties, then JS."""
    out = ["a=I18nMsg;"]
    for line in text.splitlines():
        line = line.lstrip()
        if not line or line[0] in "#!":
            continue
        m = re.match(r"((?:\\.|[^:=\s])*)\s*[:=]?\s*(.*)$", line)
        key, val = m.group(1), m.group(2)
        if _IDENT.match(key):
            out.append('a.%s="%s";' % (key, _js(val)))
        else:
            out.append('a["%s"]="%s";' % (_js(key), _js(val)))
    return "\n".join(out) + "\n"


def _included_file(query):
    """Return the fabricated contents the vulnerable servlet would include."""
    for part in query.split("&"):
        if not part.startswith("skin="):
            continue
        raw = part[len("skin="):]
        # The bug needs both the directory walk and the NUL that truncates the
        # appended suffix; the raw query must carry the literal %00.
        if "%00" not in raw.lower():
            return None
        target = unquote_to_bytes(raw.split("%00")[0]).decode("latin-1")
        if "../" not in target:
            return None
        norm = os.path.normpath("/opt/zimbra/jetty/webapps/zimbra/skins/" + target)
        if norm == "/etc/passwd":
            return FAKE_PASSWD
        if norm == "/opt/zimbra/conf/localconfig.xml":
            return FAKE_LOCALCONFIG
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/x-javascript", gz=False):
        if isinstance(body, str):
            body = body.encode()
        if gz:
            body = gzip.compress(body)
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if gz:
            self.send_header("Content-Encoding", "gzip")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path not in (RES_PATH, RES_PATH_GZ):
            self._send(404, "Not found", "text/plain")
            return
        if MODE == "vuln_noetc" and "etc/passwd" in query:
            self._send(403, "Forbidden", "text/plain")
            return
        gz = path == RES_PATH_GZ
        included = _included_file(query) if VULN else None
        if included is None:
            self._send(200, DEFAULT_BUNDLE, gz=gz)
        else:
            body = "// Basename: /skins/\n" + props2js(included) + DEFAULT_BUNDLE
            self._send(200, body, gz=gz)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
