#!/usr/bin/env python3
"""Mock EspoCRM — install/index.php (CVE-2014-7985 / -7986 / -7987).

Models an *installed* EspoCRM (ESPOCRM_INSTALLED=0: a fresh one), mounted under ESPOCRM_BASE (default "" = web
root, e.g. "/crm" to exercise the feed's context-path loop).

VULN_MODE (2.5.2): install/index.php stores every GET/POST parameter in the
session; installProcess=1 skips the "already installed → redirect" guard, and
action=errors renders errors.tpl inside index.tpl with the raw `desc`
parameter (`^^` → `<br>`) printed unescaped in
<div id="msg-box" class="alert alert-danger">…</div>, exactly as the 2.5.2
Smarty templates do.

Patched (2.6.0): `action` comes from POST only and `installProcess` is ignored,
so a GET on an installed CRM is redirected to the app root (query stripped),
and the errors action no longer reads `desc` at all.
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("ESPOCRM_MODE", "patched") == "vuln"
BASE = os.environ.get("ESPOCRM_BASE", "").rstrip("/")
# ESPOCRM_INSTALLED=0 models a fresh, not-yet-installed instance: the installer is
# legitimately open. On 2.6.0 it then renders the `main` page (action is read
# from POST only), so the TN exercises a 200 EspoCRM installer page without the
# reflection, not just a redirect.
INSTALLED = os.environ.get("ESPOCRM_INSTALLED", "1") != "0"

LANGS = {
    "labels": {
        "Errors page title": "Errors",
        "Re-check": "Re-check",
        "License Agreement": "License Agreement",
        "Main page title": "Welcome to EspoCRM",
    }
}

INDEX_TPL = """<!doctype html>
<html>\t
\t<head>
\t\t<title>EspoCRM</title>
\t\t<script type="text/javascript" src="../client/espo.min.js?r=1393404695755"></script>
\t\t<link href="../client/css/espo.min.css?r=1393404695755" rel="stylesheet">
\t\t<script type="text/javascript" src="js/install.js"></script>
\t\t<link href="css/install.css" rel="stylesheet">
\t</head>
\t<body class='install-body'>
\t\t<header id="header"></header>
\t\t<div class="container content">
\t\t\t<div class="col-md-offset-1 col-md-10">
\t\t\t\t<div class="panel panel-default">
{body}
\t\t\t\t</div>
\t\t\t</div>
\t\t</div>
\t\t<footer class="container"><p class="credit small">&copy; 2014 <a href="http://www.espocrm.com">EspoCRM</a></p></footer>
\t</body>
</html>
"""

ERRORS_TPL = """<header class="panel-heading">
\t<h4 class="panel-title">Errors</h4>
</header>
<div class="panel-body body">
\t<div id="msg-box" class="alert alert-danger">{errors}</div>
\t<div class="loading-icon hide"></div>
</div>
<footer class="modal-footer">
\t<button class="btn btn-primary" type="button" id="re-check">Re-check</button>
</footer>
<script>
\t$(function(){{
\t\tvar opt = {{
\t\t\taction: 'errors',
\t\t\tlangs: {langs},
\t\t}}
\t\tvar installScript = new InstallScript(opt);
\t}})
</script>"""

# Login page client script (CVE-2025-52575): the release build date opens the file (9.1.6 / 9.1.7).
ASSET = os.environ.get("ESPOCRM_ASSET", "client/lib/espo.js")
BUILD = os.environ.get("ESPOCRM_BUILD", "2025-06-16" if VULN_MODE else "2025-06-24")
TITLE = os.environ.get("ESPOCRM_TITLE", "EspoCRM")   # another product serving the same script
FOOTER = os.environ.get("ESPOCRM_FOOTER", "Powered by EspoCRM")   # fixed in EspoCRM, even when renamed

LOGIN_PAGE = (
    f"<!doctype html><html><head><title>{TITLE}</title>"
    f'<script src="{ASSET}?r=1798516958" data-base-path=""></script></head><body>'
    '<div id="container"></div><footer><p class="credit small">&copy; 2014 '
    f'<a href="http://www.espocrm.com" title="{FOOTER}">EspoCRM</a></p></footer></body></html>'
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _installer(self, params):
        # Installed CRM: the guard redirects unless installProcess is set (2.5.2,
        # from GET or POST); 2.6.0 never honours it.
        if INSTALLED and not (VULN_MODE and "installProcess" in params):
            self._send(302, "", extra={"Location": f"http://{self.headers.get('Host', 'localhost')}{BASE}/"})
            return
        # 2.6.0 ignores the GET `action` (POST only) and no longer reads `desc`.
        action = params.get("action", ["main"])[0] if VULN_MODE else "main"
        if action == "errors":
            desc = params.get("desc", [""])[0]
            errors = desc.replace("^^", "<br>")  # no escaping — CVE-2014-7987
            body = ERRORS_TPL.format(errors=errors, langs=json.dumps(LANGS))
        else:
            body = '<header class="panel-heading"><h4 class="panel-title">Welcome to EspoCRM</h4></header>'
        self._send(200, INDEX_TPL.format(body=body))

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path == f"{BASE}/install/index.php" or url.path == f"{BASE}/install/":
            self._installer(parse_qs(url.query))
        elif url.path in (f"{BASE}/", f"{BASE}/index.php"):
            self._send(200, LOGIN_PAGE)
        elif url.path == f"{BASE}/{ASSET}":
            self._send(200, f"/*! espocrm {BUILD} */\nvar Espo={{}};", "application/javascript")
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
