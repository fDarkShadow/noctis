#!/usr/bin/env python3
"""WordPress plugins of CVE-2017-20244 to 20248 (LOT711_PRODUCT: signup, forms, kitty, apptha, pica).

LOT711_VARIANT: "echo" answers every request by repeating it (no finding expected), "upgraded" is a
Wow Forms table with 27 columns, "old" is the one-column PICA query, "anyfile" returns /etc/passwd
for every file name (no finding expected)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT711_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT711_PRODUCT", "signup")
VARIANT = os.environ.get("LOT711_VARIANT", "")
PASSWD = "root:x:0:0:root:/root:/bin/bash\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
PLUGINS = "/wp-content/plugins/"


def split_columns(text):
    out, depth, cur = [], 0, ""
    for c in text:
        depth += {"(": 1, ")": -1}.get(c, 0)
        if c == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += c
    return out + [cur]


def evaluate(expr):
    expr = expr.strip()
    m = re.fullmatch(r"CHAR\(([\d,]+)\)", expr)
    if m:
        return "".join(chr(int(n)) for n in m.group(1).split(","))
    m = re.fullmatch(r"CONCAT\((.*)\)", expr)
    if m:
        return "".join(evaluate(a) for a in split_columns(m.group(1)))
    m = re.fullmatch(r"(\d+)\*(\d+)", expr)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    return expr


def casts_to_a_row(value):
    """True when an integer cast of the value selects row 1 or more. A fixed plugin would then act on a
    real record (mail, new subscriber): the patched mock answers with the marker so the test run fails."""
    m = re.match(r"\s*-?(\d+)", value or "")
    return bool(m) and int(m.group(1)) != 0


def union(value, width):
    """Row returned by "... WHERE id=<value>" when value is a UNION SELECT of the right width."""
    m = re.fullmatch(r"-?\d+ UNION SELECT (.*?)(?:-- -)?", value or "")
    if not m:
        return None
    cols = split_columns(m.group(1))
    return [evaluate(c) for c in cols] if len(cols) == width else None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _handle(self, form):
        url = urlsplit(self.path)
        path = url.path
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        gate = path.endswith(("/Readme.txt", "/readme.txt")) or (path == "/" and "aid" not in query)
        if VARIANT == "echo" and not gate:
            sent = unquote_plus(self.path) + " " + " ".join(form.values())
            return self._send(200, "<p>%s</p>" % sent)
        if PRODUCT == "signup":
            if path == PLUGINS + "mwp-viral-signup/Readme.txt":
                return self._send(200, "=== Wow Viral Signups ===\nStable tag: trunk\n", "text/plain")
            if path == "/wp-admin/admin-ajax.php" and form.get("action") == "wow_signup_send_free":
                if not VULN and casts_to_a_row(form.get("idsignup")):
                    return self._send(200, '{"status":"OK","facebook_des":"NOCTIS4011"}', "application/json")
                row = union(form.get("idsignup"), 20) if VULN else None
                if row:
                    return self._send(200, '{"status":"OK","facebook_des":"%s"}' % row[17], "application/json")
                return self._send(200, "")
        elif PRODUCT == "forms":
            if path == PLUGINS + "mwp-forms/Readme.txt":
                return self._send(200, "=== Wow Forms ===\nStable tag: trunk\n", "text/plain")
            if path == "/wp-admin/admin-ajax.php" and form.get("action") == "send_wow_form":
                if not VULN and casts_to_a_row(form.get("wowformid")):
                    return self._send(200, "<span>9NOCTIS4011</span>")
                row = union(form.get("wowformid"), 27 if VARIANT == "upgraded" else 20) if VULN else None
                if row:
                    return self._send(200, "<span>%s</span>" % row[15])
                return self._send(200, "")
        elif PRODUCT == "kitty":
            if path == PLUGINS + "kittycatfish/base.css.php":
                css = ""
                row = union(query.get("kc_ad"), 2) if VULN else None
                if row and row[0] == "kc_ad_css":
                    css = "/* Custom Ad CSS */\n" + row[1]
                return self._send(200, "#kittycatfish {\n position: fixed;\n}\n" + css, "text/css")
        elif PRODUCT == "apptha":
            if path == PLUGINS + "apptha-slider-gallery/readme.txt":
                return self._send(200, "=== APPTHA SLIDER GALLERY ===\nStable tag: 2.5\n", "text/plain")
            if path == PLUGINS + "apptha-slider-gallery/asgallDownload.php":
                if not VULN:
                    return self._send(200, "No direct access")
                name = query.get("imgname", "")
                found = VARIANT == "anyfile" or name.endswith("../etc/passwd")
                return self._send(200, PASSWD if found else "", "application/octet-stream")
        elif PRODUCT == "pica":
            if path in ("/", "/pica-gallery/") and (path != "/" or query.get("pagename") == "pica-gallery"):
                page = '<script src="/wp-content/plugins/pica-photo-gallery/js/pica.js"></script>\n'
                row = union(query.get("aid"), 1 if VARIANT == "old" else 4) if VULN else None
                if row:
                    page += "<span class='albphoto-context-current' >%s</span><br/>" % row[0]
                return self._send(200, page)
        return self._send(404, "Not found")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        self._handle({k: v[0] for k, v in parse_qs(raw).items()})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
