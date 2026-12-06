#!/usr/bin/env python3
import os, re, ssl, threading, json, time
import urllib.request
from urllib.parse import urlsplit, parse_qs
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("MAGENTO_MODE", "patched") == "vuln"
# CVE-2019-7139: "hidden" = SQL errors swallowed (HTTP 200), so only the
# time-based SLEEP proof works — exercises the feed's fallback branch.
SQLI_ERRORS = os.environ.get("MAGENTO_SQLI_ERRORS", "shown")

SYNC_PATH = "/catalog/product_frontend_action/synchronize"
SQL_ERROR = json.dumps({"message": "An error occurred while processing your request."})

SSRF_OK = json.dumps({"message": "Error processing request"})
NO_ENTITY = json.dumps({"message": "No such entity with %fieldName = %fieldValue",
                        "parameters": {"fieldName": "cartId", "fieldValue": None}})
INVALID = json.dumps({"message": "Invalid request parameters"})


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length) if length > 0 else b""

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path != "/rest/V1/guest-carts/1/estimate-shipping-methods":
            self._send(404, '{"message": "Resource not found."}')
            return
        raw = self._read_body()
        try:
            body = json.loads(raw)
        except Exception:
            body = {}
        address = body.get("address", {})
        if "totalsCollector" in address and not VULN_MODE:
            # Fixed: nested non-scalar constructor data is rejected.
            self._send(400, INVALID)
        elif "totalsCollector" in address:
            try:
                source = (
                    address["totalsCollector"]
                    ["collectorList"]["totalCollector"]
                    ["sourceData"]
                )
                if source.get("dataIsURL"):
                    urllib.request.urlopen(source["data"], timeout=5)
            except Exception:
                pass
            self._send(200, SSRF_OK)
        else:
            # A guest cart id that does not exist, on fixed and vulnerable
            # stores alike.
            self._send(404, NO_ENTITY)

    def _synchronize(self, query):
        """CVE-2019-7139 — simulates the vulnerable range-filter SQL builder.

        Vulnerable: with ids[0][product_id][from] == "?", the quoted `to` value
        is substituted into the WHERE clause. A `WHERE x=y` sub-select returning
        two rows (x == y) fails → 400; one row → 200 JSON. SLEEP((n)) delays n s.
        Patched: `to` stays a quoted literal → always 200 JSON, no delay.
        """
        qs = parse_qs(query, keep_blank_values=True)
        frm = qs.get("ids[0][product_id][from]", [""])[0]
        to = qs.get("ids[0][product_id][to]", [""])[0]
        if VULN_MODE and frm == "?" and to.startswith(")))"):
            m = re.search(r"SLEEP\(\((\d+)\)\)", to)
            if m:
                time.sleep(min(int(m.group(1)), 10))
            m = re.search(r"UNION SELECT 2 FROM DUAL WHERE (\d+)=(\d+)", to)
            if m and m.group(1) == m.group(2) and SQLI_ERRORS != "hidden":
                self._send(400, SQL_ERROR)
                return
        self._send(200, "[]")

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path == SYNC_PATH:
            self._synchronize(parts.query)
            return
        self._send(404, '{"message": "Resource not found."}')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
