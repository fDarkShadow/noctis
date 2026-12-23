#!/usr/bin/env python3
"""Crawl4AI Docker API mock (CVE-2026-26217, CVE-2026-26216, CVE-2026-56258, CVE-2026-56259).

CRAWL4AI_MODE:
  vuln      /html reads file:// URLs (0.7.8 reply shapes)
  patched   file:// refused with 400 (0.8.0)
  catchall  every /html request answers the passwd page (the absent-file control must suppress the finding)
  token     /crawl/job asks for a token (CVE-2026-56258)
  /crawl    vuln runs the hook arithmetic (0.7.8 error report), patched answers 403, echo returns the request
  /md       vuln calls the request's base_url (0.8.7); patched ignores it (0.8.8); auth answers 401
"""
import base64
import os
import json
import re
import urllib.request
from urllib.parse import urlsplit, urlunsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("CRAWL4AI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode("latin-1")

    def _crawl(self):
        body = self._body()
        m = re.search(r"mul\((\d+), (\d+)\)", body)
        if MODE == "echo":
            self._send(200, body, "application/json")
        elif MODE == "vuln" and m:
            err = "Failed to compile hook: 'NOCTIS%dZ'" % (int(m.group(1)) * int(m.group(2)))
            self._send(200, json.dumps({"success": True, "hooks": {"errors": [{"type": "compilation_error", "error": err}]}}), "application/json")
        else:
            self._send(403, '{"detail":"Hooks are disabled. Set CRAWL4AI_HOOKS_ENABLED=true to enable."}', "application/json")

    def _md(self):
        body = self._body()
        if MODE == "auth":
            return self._send(401, '{"detail":"Not authenticated"}', "application/json")
        try:
            req = json.loads(body)
            url = req["url"]
        except (ValueError, KeyError, TypeError):
            return self._send(422, '{"detail":[{"type":"missing","loc":["body","url"]}]}', "application/json")
        if MODE == "vuln" and req.get("base_url", "").startswith("http://"):
            try:
                u = urlsplit(req["base_url"] + "/api/generate")
                userinfo, _, host = u.netloc.rpartition("@")
                # As the real client does: a configured key is sent unless the address carries credentials.
                auth = "Basic " + base64.b64encode(userinfo.encode()).decode() if userinfo else "Bearer mock-llm-key"
                url_out = urlunsplit((u.scheme, host, u.path, u.query, u.fragment))
                urllib.request.urlopen(urllib.request.Request(url_out, data=b"{}", headers={"Authorization": auth}), timeout=5)
            except Exception:
                pass
        self._send(200, json.dumps({"url": url, "markdown": "", "success": True}), "application/json")

    def _job(self):
        """POST /crawl/job without urls (CVE-2026-56258): 0.8.7 and 0.8.8 validation replies."""
        headers = json.loads(self._body()).get("webhook_config", {}).get("webhook_headers", {})
        if MODE == "token":
            return self._send(401, '{"detail":"Not authenticated"}', "application/json")
        if MODE == "catchall":
            return self._send(200, '{"status":"ok"}', "application/json")
        errors = [{"type": "missing", "loc": ["body", "urls"], "msg": "Field required"}]
        for name, value in headers.items():
            if not isinstance(value, str):
                errors.append({"type": "string_type", "loc": ["body", "webhook_config", "webhook_headers", name],
                               "msg": "Input should be a valid string"})
            elif MODE == "patched" and name.lower() == "host":
                errors.append({"type": "value_error", "loc": ["body", "webhook_config", "webhook_headers"],
                               "msg": "Value error, webhook header not allowed: Host"})
        self._send(422, json.dumps({"detail": errors}, separators=(",", ":")), "application/json")

    def do_POST(self):
        if self.path == "/md":
            return self._md()
        if self.path == "/crawl/job":
            return self._job()
        if self.path == "/crawl":
            return self._crawl()
        try:
            url = json.loads(self._body()).get("url", "")
        except ValueError:
            url = ""
        passwd = "<p>root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin...</p>"
        if self.path != "/html":
            self._send(404, "{}", "application/json")
        elif MODE == "catchall" or (MODE == "vuln" and url == "file:///etc/passwd"):
            self._send(200, json.dumps({"html": passwd, "url": url, "success": True}, separators=(",", ":")), "application/json")
        elif MODE == "vuln":
            self._send(500, json.dumps({"detail": "500: Local file not found: " + url[7:]}), "application/json")
        else:
            self._send(400, '{"detail":"URL must start with http://, https://, raw:, raw://"}', "application/json")

    def do_GET(self):
        if self.path == "/openapi.json":
            self._send(200, '{"openapi":"3.1.0","info":{"title":"Crawl4AI API","version":"1.0.0"},"paths":{}}', "application/json")
        elif self.path == "/health":
            version = "0.8.7" if MODE in ("vuln", "auth") else "0.8.8"
            self._send(200, '{"status":"ok","timestamp":1798000000.0,"version":"%s"}' % version, "application/json")
        else:
            self._send(404, "{}", "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
