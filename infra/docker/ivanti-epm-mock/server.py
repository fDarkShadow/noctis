#!/usr/bin/env python3
import hashlib, json, os, re, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IVANTI_EPM_MODE", "patched")
VULN_MODE = MODE == "vuln"

AUTH_SUCCESS = json.dumps({
    "sessionid": "a1b2c3d4e5f6789012345678901234567890",
    "username": "administrator"
})

AUTH_DENIED = json.dumps({
    "sessionid": None,
    "error": "Authentication required"
})

# CVE-2024-29824 — UpdateStatusEvents SOAP action accepts the stacked SQLi
# payload and would execute it via xp_cmdshell on a real vulnerable server.
SOAP_RESPONSE = """<?xml version="1.0" encoding="utf-8"?>
<soap12:Envelope xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance" xmlns:xsd="http://www.w3.org/2001/XMLSchema" xmlns:soap12="http://www.w3.org/2003/05/soap-envelope">
<soap12:Body><UpdateStatusEventsResponse xmlns="http://tempuri.org/"><UpdateStatusEventsResult>true</UpdateStatusEventsResult></UpdateStatusEventsResponse></soap12:Body>
</soap12:Envelope>"""


HASH_METHODS = re.compile(r"<(GetHashForSingleFile|GetHashForWildcard|GetHashForWildcardRecursive) ")


def _fetch_url(url):
    try:
        urllib.request.urlopen(url, timeout=10)
    except Exception:
        pass


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else ""

    def do_POST(self):
        body = self._read_body()
        if self.path.startswith("/RemoteControlAuth/api/Auth"):
            try:
                data = json.loads(body)
                if data.get("logintype") == "64" and VULN_MODE:
                    self._send(200, AUTH_SUCCESS)
                else:
                    self._send(200, AUTH_DENIED)
            except (json.JSONDecodeError, AttributeError):
                self._send(400, json.dumps({"error": "Invalid request"}))
        elif self.path == "/WSVulnerabilityCore/VulCore.asmx" and "<GetHashForFile " in body:
            # CVE-2024-10811 — the fixed server wants authentication;
            # "catchall" answers a digest for any path (must stay clean).
            if MODE not in ("vuln", "catchall"):
                self._send(401, json.dumps({"error": "Unauthorized"}))
                return
            paths = re.findall(r"<string>([^<]*)</string>", body)
            result = "".join(
                "<string>%s</string>" % hashlib.md5(x.encode()).hexdigest()
                for x in paths
                if MODE == "catchall" or x.lower() == r"c:\windows\win.ini")
            self._send(200, '<?xml version="1.0" encoding="utf-8"?>'
                       '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>'
                       '<GetHashForFileResponse xmlns="http://tempuri.org/"><GetHashForFileResult>%s'
                       '</GetHashForFileResult></GetHashForFileResponse></soap:Body></soap:Envelope>' % result,
                       "text/xml; charset=utf-8")
        elif self.path == "/WSVulnerabilityCore/VulCore.asmx" and HASH_METHODS.search(body):
            # CVE-2024-13159/13160/13161 — same behaviour as GetHashForFile:
            # only the probed Windows files yield a digest.
            if MODE not in ("vuln", "catchall"):
                self._send(401, json.dumps({"error": "Unauthorized"}))
                return
            method = HASH_METHODS.search(body).group(1)
            m = re.search(r"<(?:strFileName|wildcard)>([^<]*)<", body)
            path = m.group(1).lower() if m else ""
            known = path in (r"c:\windows\win.ini", r"c:\windows\system32\drivers\etc\host*")
            digest = hashlib.md5(path.encode()).hexdigest() if known or MODE == "catchall" else ""
            self._send(200, '<?xml version="1.0" encoding="utf-8"?>'
                       '<soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/"><soap:Body>'
                       '<%sResponse xmlns="http://tempuri.org/"><%sResult>%s</%sResult></%sResponse>'
                       '</soap:Body></soap:Envelope>' % (method, method, digest, method, method),
                       "text/xml; charset=utf-8")
        elif self.path.startswith("/WSStatusEvents/EventHandler.asmx"):
            # Every EPM core answers UpdateStatusEvents, fixed or not.
            if VULN_MODE:
                # The md5 value lands in the SQL query unescaped: a stacked
                # WAITFOR holds the reply, xp_cmdshell curl calls back.
                m = re.search(r"md5=[^<]*'\s*;\s*WAITFOR DELAY '0:0:(\d+)'", body)
                if m:
                    time.sleep(min(int(m.group(1)), 10))
                m = re.search(r"xp_cmdshell\s+'curl\s+(https?://[^\s'\"]+)", body)
                if m:
                    threading.Thread(target=_fetch_url, args=(m.group(1),), daemon=True).start()
            self._send(200, SOAP_RESPONSE, "application/soap+xml; charset=utf-8")
        else:
            self._send(404, json.dumps({"error": "Not found"}))

    def do_GET(self):
        self._send(404, json.dumps({"error": "Not found"}))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
