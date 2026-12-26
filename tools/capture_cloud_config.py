#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
mitmproxy addon: 抓智慧星(博联 e-Control Plus) App 的云端配置请求
重点记录: thirdparty/productinfo/check、resource/productlist、electricinfo 等
用法: mitmdump -s capture_cloud_config.py --listen-port 8080
"""
import os
import time
from datetime import datetime

LOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "智慧星抓包_实时.log")
KEYWORDS = ["thirdparty", "productinfo", "didapply", "productlist", "product/info",
            "configfile", "getsmartplugapp", "electricinfo", "pidbysn",
            "downloadproductresource", "sgcall", "configinfo", "resourceversion",
            "ibroadlink", "broadlink.com.cn"]

def log(line):
    ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
    with open(LOG, "a", encoding="utf-8") as f:
        f.write(f"[{ts}] {line}\n")
    print(f"[{ts}] {line}", flush=True)

def hit(url):
    return any(k.lower() in url.lower() for k in KEYWORDS)

class CloudCapture:
    def request(self, flow):
        url = flow.request.pretty_url
        if not hit(url):
            return
        log("=" * 80)
        log(f"REQ {flow.request.method} {url}")
        for k, v in flow.request.headers.items():
            log(f"  H {k}: {v}")
        try:
            body = flow.request.get_text()
        except Exception:
            body = repr(flow.request.content[:4000])
        if body:
            log(f"  BODY: {body[:4000]}")

    def response(self, flow):
        url = flow.request.pretty_url
        if not hit(url):
            return
        status = flow.response.status_code
        log(f"RESP {status} {url}")
        try:
            body = flow.response.get_text()
            if body:
                log(f"  RESP-BODY: {body[:8000]}")
        except Exception:
            body = repr(flow.response.content[:4000])
            log(f"  RESP-BODY <二进制>: {body}")
        # 完整落盘：产品列表 / 配置类接口存成独立文件，不截断
        if any(k in url.lower() for k in ["productlist", "product/info", "configfile",
                                           "getsmartplugapp", "product/version", "electricinfo"]):
            safe = url.split("/")[-1].split("?")[0] or "root"
            out = os.path.join(os.path.dirname(LOG),
                               f"完整响应_{safe}_{datetime.now():%H%M%S}.txt")
            with open(out, "w", encoding="utf-8") as f:
                f.write(f"URL: {url}\n")
                for k, v in flow.request.headers.items():
                    f.write(f"REQ-H {k}: {v}\n")
                try:
                    f.write(f"REQ-BODY: {flow.request.get_text()}\n")
                except Exception:
                    f.write(f"REQ-BODY: {repr(flow.request.content)}\n")
                f.write("\n===== RESPONSE =====\n")
                try:
                    f.write(flow.response.get_text())
                except Exception:
                    f.write(repr(flow.response.content))
            log(f"  >>> 完整响应已存: {os.path.basename(out)}")
        log("=" * 80)

addons = [CloudCapture()]

if __name__ == "__main__":
    log("脚本直接运行无意义，请用 mitmdump -s 加载")
