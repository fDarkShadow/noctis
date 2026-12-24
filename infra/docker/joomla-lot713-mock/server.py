#!/usr/bin/env python3
"""Joomla with five vulnerable components (CVE-2017-20255 to 20259).

LOT713_MODE: vuln, patched, subdir (Joomla under /joomla), version (errors hidden,
only the manifest tells), other (no such component), reflect (echoes the query).
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT713_MODE", os.environ.get("LOT713_DEFAULT", "patched"))
# md5("7331"), cut the way MySQL cuts an XPATH error message
MARK = "~ac64504cc249b070772848642cff"
EXPR = "EXTRACTVALUE(1,CONCAT(0x7e,MD5(7331)))"

# component -> (parameter, text before the injected expression)
SINKS = {
    "com_bookpro": ("visatype", "1 AND "),
    "com_surveyforce": ("invite", "x' AND "),
    "com_joomlaquiz": ("stu_quiz_id", "0' AND "),
    "com_pofos": ("id", "1 AND "),
    "com_osdownloads": ("id", "1 AND "),
}

# component -> the other query parameters that reach the sink
ROUTES = {
    "com_bookpro": {"view": "popup"},
    "com_surveyforce": {"task": "start_invited"},
    "com_joomlaquiz": {"task": "ajaxaction.flag_question"},
    "com_pofos": {"view": "pofo"},
    "com_osdownloads": {"view": "item"},
}

# component -> (manifest file, <name>, affected release, fixed release)
MANIFESTS = {
    "com_surveyforce": ("surveyforce.xml", "COM_SURVEYFORCE", "3.2.4", "3.2.5"),
    "com_joomlaquiz": ("joomlaquiz.xml", "COM_JOOMLAQUIZ", "3.7.4", "3.7.5"),
    "com_pofos": ("pofos.xml", "com_pofos", "1.6.1", "1.6.2"),
    "com_osdownloads": ("osdownloads.xml", "com_osdownloads", "1.7.4", "1.7.5"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        path = url.path
        if MODE == "subdir":
            if not path.startswith("/joomla/"):
                return self._send(404, "Not found")
            path = path[len("/joomla"):]
        if MODE == "reflect":
            return self._send(200, "<p>XPATH syntax error: %s</p>" % self.path)
        if MODE == "other":
            return self._send(404, "Not found")

        for comp, (name, tag, affected, fixed) in MANIFESTS.items():
            if path == f"/administrator/components/{comp}/{name}":
                release = fixed if MODE == "patched" else affected
                return self._send(200, '<?xml version="1.0" encoding="utf-8"?>\n<extension type="component">\n'
                                  f"  <name>{tag}</name>\n  <version>{release}</version>\n</extension>\n",
                                  "application/xml")

        query = parse_qs(url.query)
        comp = query.get("option", [""])[0]
        if path != "/index.php" or comp not in SINKS:
            return self._send(404, "Not found")
        param, prefix = SINKS[comp]
        value = query.get(param, [""])[0]
        route = all(query.get(k, [""])[0] == v for k, v in ROUTES[comp].items())
        if MODE in ("vuln", "subdir") and route and value.startswith(prefix + EXPR):
            return self._send(500, "<title>Error: 1105 XPATH syntax error: &#039;%s...&#039;</title>" % MARK)
        self._send(200, "<html><body>Component page</body></html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
