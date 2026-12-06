#!/usr/bin/env python3
"""Mock for CVE-2019-9670 (Zimbra Collaboration Autodiscover XXE -> file read).

Mirrors zm-mailbox AutoDiscoverServlet.doPost + Jetty's error page:

- vuln: the AcceptableResponseSchema value is "resolved". An external entity on
  file:///etc/passwd yields a FABRICATED passwd file (no real file is read), which
  is not a known schema, so the servlet answers
  503 "Requested response schema not available <file content>". An entity on any
  other (absent) file fails the parse: 400 "Body cannot be parsed".
- patched: DISALLOW_DOCTYPE_DECL — any DOCTYPE fails the parse: 400.
- blanket: answers every POST with the 503 passwd page (honeypot-like responder
  that the feed's absent-file control must reject).

ZIMBRA_9670_MODE = vuln | patched | blanket (default patched).
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ZIMBRA_9670_MODE", "patched")

AUTODISCOVER_PATH = "/autodiscover/autodiscover.xml"
NS_OUTLOOK = "http://schemas.microsoft.com/exchange/autodiscover/outlook/responseschema/2006a"
NS_MOBILE = "http://schemas.microsoft.com/exchange/autodiscover/mobilesync/responseschema/2006"

# FABRICATED passwd content returned in place of the real file.
FAKE_PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "zimbra:x:999:999::/opt/zimbra:/bin/bash\n"
)

_ENTITY_DECL = re.compile(r"<!ENTITY\s+(\w+)\s+SYSTEM\s+[\"']([^\"']*)[\"']", re.I)
_TAG = lambda t: re.compile(r"<%s>(.*?)</%s>" % (t, t), re.S)


def _resolve(text, entities):
    """Expand &name; references; None when an entity target cannot be read."""
    out = text
    for name, uri in entities.items():
        ref = "&%s;" % name
        if ref not in out:
            continue
        if uri != "file:///etc/passwd":
            return None  # FileNotFoundException -> parse failure
        out = out.replace(ref, FAKE_PASSWD)
    return out


def _jetty_error(code, reason, uri):
    msg = html.escape(reason, quote=False)
    return (
        "<html>\n<head>\n"
        '<meta http-equiv="Content-Type" content="text/html;charset=ISO-8859-1"/>\n'
        "<title>Error %d %s</title>\n</head>\n"
        "<body><h2>HTTP ERROR %d</h2>\n"
        "<p>Problem accessing %s. Reason:\n<pre>    %s</pre></p><hr>"
        "<a href=\"http://eclipse.org/jetty\">Powered by Jetty:// 9.3.5.v20151012</a><hr/>\n"
        "</body>\n</html>\n" % (code, msg, code, html.escape(uri), msg)
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=iso-8859-1"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _error(self, code, reason):
        self._send(code, _jetty_error(code, reason, self.path.split("?")[0]))

    def do_POST(self):
        path = self.path.split("?")[0]
        if path.lower() != AUTODISCOVER_PATH:
            self._error(404, "Not Found")
            return
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", "replace") if length > 0 else ""

        if MODE == "blanket":
            self._error(503, "Requested response schema not available " + FAKE_PASSWD)
            return

        has_doctype = "<!DOCTYPE" in raw.upper()
        if MODE != "vuln" and has_doctype:
            self._error(400, "Body cannot be parsed")
            return

        entities = {m.group(1): m.group(2) for m in _ENTITY_DECL.finditer(raw)}
        resolved = _resolve(raw, entities)
        if resolved is None or "<Request>" not in resolved:
            self._error(400, "Body cannot be parsed")
            return
        email = (_TAG("EMailAddress").search(resolved) or [None, ""])[1]
        schema = (_TAG("AcceptableResponseSchema").search(resolved) or [None, ""])[1]
        if not email:
            self._error(400, "No Email address is specified in the Request")
            return
        if schema and schema not in (NS_OUTLOOK, NS_MOBILE):
            self._error(503, "Requested response schema not available " + schema)
            return
        self._error(401, "Unauthorized")  # real servlet asks for Basic auth next

    def do_GET(self):
        self._error(405, "HTTP method GET is not supported by this URL")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
