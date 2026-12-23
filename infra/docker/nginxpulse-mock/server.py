#!/usr/bin/env python3
"""NginxPulse /api/stats/:type (CVE-2026-129171), replies copied from the real 1.6.25 and 1.6.26 images.

NGINXPULSE_MODE: vuln | patched | keyed (access key set) | setup (database not configured) | echo (catch-all)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

MODE = os.environ.get("NGINXPULSE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, obj):
        data = json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "echo":
            return self.reply(500, {"error": "SQLSTATE 42P01 " + self.path})
        if url.path != "/api/stats/overall":
            return self.reply(404, {"error": "not found"})
        if MODE == "keyed":
            return self.reply(401, {"error": "需要访问密钥"})
        if MODE == "setup":
            return self.reply(503, {"error": "初始化模式暂不支持统计查询"})
        if MODE != "vuln":
            return self.reply(400, {"error": "站点不存在"})
        site = parse_qs(url.query).get("id", [""])[0]
        table = (site + "_agg_daily").replace('"."', ".")
        return self.reply(500, {"error": '查询失败: 获取总体统计失败: 查询总体统计数据失败: ERROR: relation "%s" does not exist (SQLSTATE 42P01)' % table})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
