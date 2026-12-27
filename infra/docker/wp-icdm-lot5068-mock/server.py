#!/usr/bin/env python3
# Mock of four WordPress plugins with cross-site scripting flaws: MBE eShip (CVE-2024-37953), Simple Responsive Slider
# (CVE-2024-37954), codoc (CVE-2024-37961), Predictive Search for WooCommerce (CVE-2024-38669), and of the Home page of
# Pepperl+Fuchs ICDM-RX (CVE-2024-38502). MOCK_PRODUCT picks one, MOCK_MODE: vuln, patched, other (another component),
# boundary (MBE eShip 2.2.4, last affected release).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "mbe")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

PLUGINS = {
    "mbe": ("mail-boxes-etc", "MBE eShip", "2.1.2", "2.3.0"),
    "srs": ("simple-responsive-slider", "Simple Responsive Slider", "0.2.2.5", "0.2.3"),
    "codoc": ("codoc", "codoc", "0.9.51.12", "0.9.52"),
    "wcps": ("woocommerce-predictive-search", "Predictive Search for WooCommerce", "6.0.1", "6.1.0"),
}
ICDM = {"vuln": "Modbus Server 7.10", "patched": "Modbus Server 7.12", "eipmb": "EtherNet/IP - Modbus 1.01.11",
        "eipmb-fixed": "EtherNet/IP - Modbus 1.09", "socket": "SocketServer 11.65", "other": "Modbus Server 7.10",
        "devicemaster": "SocketServer 11.52"}


def readme():
    _, name, vuln, fixed = PLUGINS[PRODUCT]
    if MODE == "other":
        return "=== Some Other Plugin ===\nStable tag: 1.0\n\n== Changelog ==\n\n= 1.0 =\n* First release\n"
    version = fixed if MODE == "patched" else "2.2.4" if MODE == "boundary" else vuln
    return f"=== {name} ===\nStable tag: {version}\n\n== Changelog ==\n\n= {version} - 2024/03/16 =\n* Changes\n"


def icdm_home():
    brand = {"other": "Some Router Vendor", "devicemaster": "&copy; Comtrol"}.get(MODE, "&copy; Pepperl+Fuchs")
    model = "DeviceMaster Info" if MODE in ("devicemaster", "eipmb", "eipmb-fixed", "other") else "ICDM-RX"
    return (f'<!DOCTYPE html><html><head><title>Home</title></head><body><h3>{model}</h3><table>'
            f'<tr><td><b>Firmware:</b></td><td>{ICDM[MODE]}</td></tr>'
            f'<tr><td><b>Device Name:</b></td><td></td></tr></table><p>{brand}</p></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if PRODUCT == "icdm":
            return self._send(200, icdm_home()) if self.path == "/" else self._send(404, "Not found")
        if self.path == f"{PREFIX}/wp-content/plugins/{PLUGINS[PRODUCT][0]}/readme.txt":
            return self._send(200, readme(), "text/plain")
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
