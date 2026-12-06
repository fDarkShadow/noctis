#!/usr/bin/env python3
"""ActiveMQ Classic web console Jolokia mock (CVE-2026-34197).

Mirrors what real brokers answer (checked on apache/activemq-classic 5.18.3 /
6.1.0 and the 5.19.4 / 6.2.3 binaries):
  - /api/jolokia/ behind Basic auth admin:admin (401 HTML page otherwise);
    ACTIVEMQ_AUTH=none serves it without authentication (6.0.0–6.1.1).
  - Jolokia strict origin checking: no / foreign Origin header → HTTP 200 with a
    JSON error status 403 ("Origin null is not allowed to call this agent").
  - addNetworkConnector: vuln accepts static:(vm://…?brokerConfig=xbean:<url>),
    fetches <url> and returns "NC"; patched refuses any vm: URI with
    "VM scheme is not allowed"; both reject a discovery: URI.
  - ACTIVEMQ_EXISTING_NC=1 pre-registers a configured network connector "NC".
"""
import base64, json, os, re, threading, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("ACTIVEMQ_MODE", "patched") == "vuln"
AUTH_REQUIRED = os.environ.get("ACTIVEMQ_AUTH", "basic") != "none"
VERSION = "5.18.3" if VULN_MODE else "5.19.4"
BROKER_MBEAN = "org.apache.activemq:brokerName=localhost,type=Broker"
NC_MBEAN = ("org.apache.activemq:brokerName=localhost,connector=networkConnectors,"
            "networkConnectorName=NC,type=Broker")
EXPECTED_AUTH = "Basic " + base64.b64encode(b"admin:admin").decode()

_lock = threading.Lock()
# Network connectors by name, in creation order (removeNetworkConnector drops the first match).
_connectors = ["NC"] if os.environ.get("ACTIVEMQ_EXISTING_NC") == "1" else []

UNAUTHORIZED_PAGE = """<html>
<head>
<meta http-equiv="Content-Type" content="text/html;charset=ISO-8859-1"/>
<title>Error 401 Unauthorized</title>
</head>
<body><h2>HTTP ERROR 401 Unauthorized</h2>
<table>
<tr><th>URI:</th><td>/api/jolokia/</td></tr>
<tr><th>STATUS:</th><td>401</td></tr>
<tr><th>MESSAGE:</th><td>Unauthorized</td></tr>
<tr><th>SERVLET:</th><td>-</td></tr>
</table>

</body>
</html>
"""


def _fetch_url(url):
    # The real connector retries the URL a few times; once is enough here.
    try:
        urllib.request.urlopen(url, timeout=10)
    except Exception:
        pass


def _error(req, etype, msg, status):
    return {"request": req, "error_type": etype, "error": f"{etype} : {msg}", "status": status}


def _broker_mbean(name):
    return name in (BROKER_MBEAN, "org.apache.activemq:type=Broker,brokerName=localhost")


def _jolokia(req):
    rtype = req.get("type")
    mbean = req.get("mbean", "")
    if rtype == "read" and mbean.startswith("org.apache.activemq:") and "type=Broker" in mbean \
            and req.get("attribute") == "BrokerVersion":
        return {"request": req, "value": {BROKER_MBEAN: {"BrokerVersion": VERSION}}, "status": 200}
    if rtype == "search" and "connector=networkConnectors" in mbean:
        with _lock:
            found = [NC_MBEAN] if "NC" in _connectors else []
        return {"request": req, "value": found, "status": 200}
    if rtype == "exec" and _broker_mbean(mbean):
        op = req.get("operation", "")
        args = req.get("arguments") or [""]
        arg = str(args[0])
        if op.startswith("addNetworkConnector"):
            if arg.startswith("discovery:"):
                return _error(req, "java.io.IOException",
                              "DiscoveryAgent scheme NOT recognized: [discovery]", 500)
            if "vm:" in arg.lower():
                if not VULN_MODE:
                    return _error(req, "java.lang.IllegalArgumentException",
                                  "VM scheme is not allowed", 400)
                m = re.search(r'brokerConfig=xbean:(https?://[^)\s"\'\\]+)', arg)
                if m:
                    threading.Thread(target=_fetch_url, args=(m.group(1),), daemon=True).start()
            with _lock:
                _connectors.append("NC")
            return {"request": req, "value": "NC", "status": 200}
        if op.startswith("removeNetworkConnector"):
            with _lock:
                if arg in _connectors:
                    _connectors.remove(arg)
                    return {"request": req, "value": True, "status": 200}
            return _error(req, "java.util.NoSuchElementException",
                          f"Not connector matched the given name: {arg}", 500)
    return _error(req, "javax.management.InstanceNotFoundException", mbean, 404)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(length).decode("utf-8", errors="replace")

        if not self.path.startswith("/api/jolokia"):
            self._send(404, "Not found", ct="text/plain")
            return
        if AUTH_REQUIRED and self.headers.get("Authorization") != EXPECTED_AUTH:
            self._send(401, UNAUTHORIZED_PAGE, ct="text/html;charset=iso-8859-1")
            return
        try:
            req = json.loads(body)
        except ValueError:
            self._send(200, json.dumps(_error({}, "java.lang.IllegalArgumentException",
                                              "Invalid JSON request", 400)))
            return
        origin = self.headers.get("Origin") or "null"
        if not re.match(r"^[a-z]+://localhost", origin):
            self._send(200, json.dumps(_error(req, "java.lang.Exception",
                                              f"Origin {origin} is not allowed to call this agent", 403)))
            return
        if isinstance(req, list):
            self._send(200, json.dumps([_jolokia(r) for r in req]))
        else:
            self._send(200, json.dumps(_jolokia(req)))

    def do_GET(self):
        self._send(200, "<html><head><title>Apache ActiveMQ</title></head><body>Apache ActiveMQ Web Console</body></html>",
                   ct="text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
