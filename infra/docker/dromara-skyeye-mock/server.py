#!/usr/bin/env python3
"""Dromara Skyeye: xxl-job-admin job endpoint and textToSpeech. vuln is unprotected; patched requires a login; slow is always slow; other is stock xxl-job-admin."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("SKYEYE_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json", headers=()):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        for key, value in headers:
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(data)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_POST(self):
        path = urlsplit(self.path).path
        body = self._body()
        if path == "/jobinfo/addJob":
            if MODE == "vuln":
                self._send(200, '{"returnCode":"0","code":500,"msg":"请选择执行器","content":null,"bean":null}')
            elif MODE == "other":
                self._send(404, '{"timestamp":0,"status":404,"error":"Not Found","path":"/jobinfo/addJob"}')
            else:
                self._send(302, "", headers=[("Location", "/toLogin")])
            return
        if path != "/post/TtsController/textToSpeech" or MODE == "other":
            self._send(404, "Not found", "text/plain")
            return
        if MODE == "patched":
            self._send(200, '{"returnCode":"-9000","returnMessage":"请登录"}')
            return
        try:
            params = json.loads(body)
            text, fmt = params["text"], params.get("format", "wav")
        except (ValueError, KeyError, TypeError):
            self._send(200, '{"returnCode":"-9999","returnMessage":"文字转语音失败"}')
            return
        if MODE == "slow":
            time.sleep(8)
        sleep = re.search(r"'\);Start-Sleep -s (\d+);#$", fmt)
        if MODE == "vuln" and sleep:
            time.sleep(min(int(sleep.group(1)), 10))
        # The real service reports File.getName(): only what follows the last separator.
        name = re.split(r"[/\\]", "tts_%d.%s" % (int(time.time() * 1000), fmt))[-1]
        bean = {"fileName": name, "fileSize": 0, "audioFilePath": "/images/upload/tts/" + name,
                "text": text, "format": fmt}
        self._send(200, json.dumps({"returnCode": 0, "returnMessage": "成功", "bean": bean, "total": 1}))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
