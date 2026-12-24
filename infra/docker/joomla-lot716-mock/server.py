#!/usr/bin/env python3
"""Shared mock for the Joomla! component SQL injections CVE-2017-20270 to CVE-2017-20274.

MOCK selects the component. JOOMLA_MODE=vuln puts the request value into the query (the database
error quotes the value extractvalue() computed) and serves an affected manifest; patched escapes it
and serves a newer manifest. MODE: reflect echoes the request in an error page (run on the
patched image),
silent hides database errors (only the manifest remains), other is a different component."""
import html, os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

VULN = os.environ.get("JOOMLA_MODE", "patched") == "vuln"
MODE = os.environ.get("MODE", "")
COMPONENTS = {
    "twitchtv": {
        "com": "com_twitchtv",
        "label": "Twitch TV",
        "ver": "1.1",
        "params": [
            "username",
            "id"
        ]
    },
    "streetguess": {
        "com": "com_streetguess",
        "label": "StreetGuessr Game",
        "ver": "1.1.8",
        "params": [
            "catid"
        ]
    },
    "upl": {
        "com": "com_upl",
        "label": "Ultimate Property Listing",
        "ver": "1.0.2",
        "params": [
            "sf_selectuser_id"
        ]
    },
    "registrationpro": {
        "com": "com_registrationpro",
        "label": "Event Registration Pro",
        "ver": "4.1.3",
        "params": [
            "id"
        ]
    },
    "lmsking": {
        "com": "com_lmsking",
        "label": "LMS King Professional",
        "ver": "3.2.4.0",
        "params": [
            "cp_id"
        ]
    }
}
C = COMPONENTS[os.environ.get("MOCK", "twitchtv")]
KEY = os.environ.get("MOCK", "twitchtv")
XPATH = re.compile(r"extractvalue\(1,concat\(0x7e,0x6e6f63746973,(\d+)\*(\d+)\)\)", re.I)
NEWER = {"1.1": "1.2", "1.1.8": "1.1.13", "1.0.2": "1.0.3", "4.1.3": "4.1.4", "3.2.4.0": "3.2.4.1"}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        com = "com_other" if MODE == "other" else C["com"]
        if u.path == "/administrator/components/%s/%s.xml" % (com, com[4:]):
            name = "com_other" if MODE == "other" else C["label"]
            ver = C["ver"] if VULN else NEWER[C["ver"]]
            return self._send(200, '<?xml version="1.0"?><extension type="component"><name>%s</name>'
                              "<version>%s</version></extension>" % (name, ver), "application/xml")
        q = parse_qs(u.query, keep_blank_values=True)
        if u.path != "/index.php" or q.get("option", [""])[0] != com:
            return self._send(404, "Not found")
        value = next((q[p][0] for p in C["params"] if p in q), "")
        if MODE == "reflect":
            return self._send(500, "<html><body>XPATH syntax error in request %s</body></html>" % html.escape(value))
        m = XPATH.search(value)
        if VULN and MODE != "silent" and m and (value.startswith("0||") if KEY == "registrationpro" else value.startswith("1'||") and value.endswith("||'")):
            return self._send(500, "<html><body>XPATH syntax error: &#039;~noctis%d&#039;</body></html>"
                              % (int(m.group(1)) * int(m.group(2))))
        return self._send(200, "<html><body><h1>%s</h1></body></html>" % C["label"])


if __name__ == "__main__":
    serve(Handler, HTTPServer)
