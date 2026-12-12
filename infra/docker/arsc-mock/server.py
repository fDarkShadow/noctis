#!/usr/bin/env python3
"""ARSC mock — CVE-2011-2181 (version fingerprint on base/index.php).

ARSC_MODE:
  vuln     login page shows the badge and "[v3.3-rc2]" (QoD 70); base/admin/login.php
           prints arsc_message and base/dereferer.php prints arsc_link unescaped
           (CVE-2011-2470 / CVE-2011-2180).
  patched  same page, fixed release "[v3.3-rc3]"; both parameters HTML-escaped.
  decoy    no ARSC badge but the same version text (product gate; must stay clean);
           the two scripts still reflect, only the badge gate stops the feeds.
  reflector badge present, but every *.php under base/ prints its parameters
           unescaped (generic reflector, stopped by the absent-script witness).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ARSC_MODE", "patched")
DIRS = ("/arsc", "/chat", "")

PAGE = """<html>
 <head><title>ARSC</title></head>
 <body>
  <center>
   <table align="center" cellpadding="1" cellspacing="0" border="0" bgcolor="#EEEEEE">
    <tr>
     <td><a href="http://manuel.kiessling.net/projects/software/arsc/" target="_blank"><img src="pic/arsc_poweredby102x47.jpg" width="102" height="47" border="0" title="%s"></a></td>
    </tr>
   </table>
   <font face="Arial" size="1" color="#000000">
    [v%s]
   </font>
  </center>
 </body>
</html>"""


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

    def _reflect(self, path):
        """CVE-2011-2470 / CVE-2011-2180 endpoints (added; the index page is unchanged)."""
        for d in DIRS:
            if path in (d + "/base/admin/login.php", d + "/base/dereferer.php") or (
                    MODE == "reflector" and path.startswith(d + "/base/") and path.endswith(".php")):
                q = dict(parse_qsl(urlsplit(self.path).query, keep_blank_values=True))
                v = q.get("arsc_message", q.get("arsc_link", ""))
                if MODE == "patched":
                    v = html.escape(v)
                if path.endswith("dereferer.php"):
                    body = '<html><head><meta http-equiv="Refresh" content="0; URL=%s"></head><body></body></html>' % v
                else:
                    body = '<html><body><font face="Arial" color="#FF0000"><b>%s</b></font></body></html>' % v
                self._send(200, body)
                return True
        return False

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "reflector" and any(path == d + "/base/index.php" for d in DIRS):
            return self._send(200, PAGE % ("Powered by ARSC", "3.3-rc2"))
        if self._reflect(path):
            return
        if not any(path == d + "/base/index.php" for d in DIRS):
            return self._send(404, "Not found")
        if MODE == "vuln":
            return self._send(200, PAGE % ("Powered by ARSC", "3.3-rc2"))
        if MODE == "patched":
            return self._send(200, PAGE % ("Powered by ARSC", "3.3-rc3"))
        return self._send(200, PAGE % ("Some other chat", "3.3-rc2"))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
