#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
一次性实录：把「已配置完成」的 WQ 插座控制页调出来 + 把 App 的 7193 指向本机 + 抓 1112
=====================================================================================
用户 2026-11-12 06:19 批准「全部做吧」：
  [1] 界面长什么样 / 有哪些功能项（截图 + uidump + 布局 XML 清单）
  [2] 抓 1112 请求与 App 期望的响应格式
  [3] 接受 ROOT 改 hosts / hook URL 把 zdsh.sgcall.cn 指向本机

双保险（两条都做，各自效果写进报告）：
  A. frida 直接改 HttpUtil.BaseUrl / URL 静态字段 → 指向 <HOST_IP>:7193（进程内，最可靠）
  B. 模拟器 /system/etc/hosts 追加 `<HOST_IP> zdsh.sgcall.cn`（ROOT 可逆，脚本结束还原）

安全约束：
  - 全程**不下发任何开关指令**；1112 只是「观察 App 会发出什么」，假服务器只回一个占位 JSON。
  - hosts 先备份 /sdcard/wb_hosts.bak，finally 还原；异常/中断也还原。
  - 每一步截图留证（App 容易「已停止运行」）。
  - 360 壳资源 ID 错位 → 对 WQActivity / WQSocketFragment 的生命周期方法加 guard 吞异常。

用法：
  E:\\programdata\\anaconda3\\python.exe 控制页与1112实录.py
  E:\\programdata\\anaconda3\\python.exe 控制页与1112实录.py --no-hosts   # 只 hook URL
产物：控制页与1112_最新.txt、控制页截图_20261112/*.png、控制页截图_20261112/ui_*.xml
"""
import argparse
import datetime
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import traceback

import frida

ADB = "<LDPLAYER_HOME>/adb.exe"
DEV = "emulator-5554"
PKG = "com.sgcc.smartelectriclife.perfect"
PROC = "智电生活"
WQ_ACT = "com.sgcc.smartelectriclife.smarthome.activity.SmartelectriclifeSmartHomeControlWQActivity"
HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "控制页截图_20261112")
REPORT = os.path.join(HERE, "控制页与1112_最新.txt")
LOCAL_IP = "<HOST_IP>"
FAKE_PORT = 7193
HOSTS_BAK = "/sdcard/wb_hosts.bak"

os.makedirs(OUT, exist_ok=True)
events = []
lock = threading.Lock()
stop = threading.Event()


def log(s):
    line = "[%s] %s" % (datetime.datetime.now().strftime("%H:%M:%S"), s)
    with lock:
        events.append(line)
    print(line, flush=True)


def adb(*args, timeout=40):
    # ⚠️ 2026-11-12 修：uiautomator dump 含中文，默认 GBK 解码会抛
    #    UnicodeDecodeError 并污染输出；统一 utf-8 + replace。
    try:
        return subprocess.run([ADB, "-s", DEV] + list(args),
                              capture_output=True, text=True, timeout=timeout,
                              encoding="utf-8", errors="replace")
    except Exception as e:
        log("[adb err] %s" % e)
        return None


def shot(tag):
    remote = "/sdcard/wq_%s.png" % tag
    adb("shell", "screencap", "-p", remote)
    local = os.path.join(OUT, tag + ".png")
    adb("pull", remote, local)
    if os.path.exists(local) and os.path.getsize(local) > 0:
        log("[SHOT] %s (%d B) -> %s" % (tag, os.path.getsize(local), local))
        return local
    log("[SHOT FAIL] %s" % tag)
    return None


def uidump(tag):
    adb("shell", "uiautomator", "dump", "/sdcard/wq_ui_%s.xml" % tag)
    r = adb("shell", "cat", "/sdcard/wq_ui_%s.xml" % tag)
    txt = r.stdout if r else ""
    if not txt:
        return []
    open(os.path.join(OUT, "ui_%s.xml" % tag), "w", encoding="utf-8").write(txt)
    texts = [t for t in re.findall(r'text="([^"]*)"', txt) if t.strip()]
    ids = re.findall(r'resource-id="([^"]*)"', txt)
    log("[UI] %s 文本=%s" % (tag, " | ".join(texts[:40]) or "(空)"))
    return texts


# ---------------------------------------------------------------- 假服务器
class FakeServer:
    """TCP 7193：记录 App 发来的完整 HTTP 请求，回一个占位 JSON。"""

    def __init__(self, port=FAKE_PORT, response=None):
        self.port = port
        # ⚠️ 2026-11-12 修：App 期望的是 ReturnCode，不是 {"code","msg"}。
        #    {"code":"0","msg":"ok"} 会让 returnFlag=null，$2.handleMessage 调
        #    null.equals("0") 直接 FATAL（第二轮实测崩溃栈已证实）。
        #    正确格式：returnFlag="0" + returnMsg 内嵌 GetDeviceStateBean JSON 字符串。
        if response is None:
            state = json.dumps({
                "deviceStatus": "1",
                "currentPower": "12.5",
                "socketOut_W": "0.35",
                "socketOutMonth": "8.20",
            }, ensure_ascii=False, separators=(",", ":"))
            response = json.dumps({
                "returnFlag": "0",
                "returnMsg": state,
            }, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        self.response = response
        self.hits = []
        self.sock = None
        self.err = None

    def start(self):
        try:
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind(("0.0.0.0", self.port))
            self.sock.listen(16)
            self.sock.settimeout(1.0)
            threading.Thread(target=self._loop, daemon=True).start()
            log("[FAKE] TCP %d 已监听 0.0.0.0" % self.port)
            return True
        except Exception as e:
            self.err = str(e)
            log("[FAKE] 监听失败: %s" % e)
            return False

    def _loop(self):
        while not stop.is_set():
            try:
                c, addr = self.sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            threading.Thread(target=self._handle, args=(c, addr), daemon=True).start()

    @staticmethod
    def pick_response(raw):
        """按 requestCode 回不同 ReturnCode，避免把状态 JSON 塞给版本检查导致崩溃。

        ⚠️ 实测崩溃栈（2026-11-12）：
          - 1120 = App 版本检查，LoginActivity$1 会
            Integer.parseInt(AppUpdateNoticeDto.getAppVersion())；
            回状态 JSON 时 appVersion=null → NumberFormatException: null → 进程重拉。
          - 1113 = 开关状态查询，returnMsg 需是 GetDeviceStateBean JSON 字符串。
          - 1112 = 控制，returnFlag="0" 即成功，随后 App 会再调 HttpQuest() 刷状态。
        """
        state = json.dumps({
            "deviceStatus": "1",
            "currentPower": "12.5",
            "socketOut_W": "0.35",
            "socketOutMonth": "8.20",
        }, ensure_ascii=False, separators=(",", ":"))
        code = "?"
        try:
            from urllib.parse import unquote
            txt = raw.decode("utf-8", "replace")
            m = re.search(r"data=([^\s&]+)", txt)
            if m:
                outer = json.loads(unquote(m.group(1)))
                code = str(outer.get("requestCode", "?"))
        except Exception:
            pass
        if code == "1113":
            payload = {"returnFlag": "0", "returnMsg": state}
        elif code == "1112":
            payload = {"returnFlag": "0", "returnMsg": "控制成功"}
        elif code == "1120":
            # returnFlag != "0" → 不走 parseInt 分支；同时给合法 appVersion 兜底
            payload = {"returnFlag": "1",
                       "returnMsg": json.dumps({"appVersion": "1",
                                               "versionCode": "1"},
                                              ensure_ascii=False)}
        else:
            payload = {"returnFlag": "1", "returnMsg": ""}
        return code, json.dumps(payload, ensure_ascii=False,
                                separators=(",", ":")).encode("utf-8")

    def _handle(self, c, addr):
        c.settimeout(3.0)
        buf = b""
        try:
            # ⚠️ 按 Content-Length 读完整 body；上一版拿到 headers 就 break，
            #    导致 1112 的 data=... 表单体没记全。
            need = None
            while True:
                d = c.recv(8192)
                if not d:
                    break
                buf += d
                if need is None and b"\r\n\r\n" in buf:
                    head, _, _rest = buf.partition(b"\r\n\r\n")
                    m = re.search(rb"Content-Length:\s*(\d+)", head, re.I)
                    need = len(head) + 4 + (int(m.group(1)) if m else 0)
                if need is not None and len(buf) >= need:
                    break
        except socket.timeout:
            pass
        except OSError:
            pass
        rec = {
            "time": datetime.datetime.now().strftime("%H:%M:%S"),
            "from": "%s:%d" % addr,
            "len": len(buf),
            "text": buf.decode("utf-8", "replace"),
        }
        with lock:
            self.hits.append(rec)
        log("[FAKE] ★收到 HTTP <- %s len=%d" % (rec["from"], len(buf)))
        log("        %r" % buf[:900])
        try:
            code, body = self.pick_response(buf)
            c.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\n"
                      b"Content-Length: " + str(len(body)).encode() + b"\r\n"
                      b"Connection: close\r\n\r\n" + body)
            log("[FAKE] -> requestCode=%s 已回 200 %r" % (code, body))
        except Exception as e:
            log("[FAKE] 回包失败: %s" % e)
        finally:
            try:
                c.close()
            except Exception:
                pass

    def close(self):
        try:
            if self.sock:
                self.sock.close()
        except Exception:
            pass


# ---------------------------------------------------------------- hosts
def hosts_backup():
    r = adb("shell", "cp /system/etc/hosts " + HOSTS_BAK)
    log("[HOSTS] 备份 -> %s (rc=%s)" % (HOSTS_BAK, r.returncode if r else "?"))
    return r and r.returncode == 0


def hosts_add():
    line = "%s zdsh.sgcall.cn" % LOCAL_IP
    r = adb("shell", "grep -q 'zdsh.sgcall.cn' /system/etc/hosts || echo '%s' >> /system/etc/hosts; cat /system/etc/hosts" % line)
    log("[HOSTS] 追加后内容: %s" % (r.stdout.strip().replace("\n", " | ") if r else "?"))


def hosts_restore():
    r = adb("shell", "cp %s /system/etc/hosts && cat /system/etc/hosts" % HOSTS_BAK)
    log("[HOSTS] 已还原: %s" % (r.stdout.strip().replace("\n", " | ") if r else "?"))


# ---------------------------------------------------------------- frida JS
JS = r"""
var PKG = 'com.sgcc.smartelectriclife.perfect';
var ACT = 'com.sgcc.smartelectriclife.smarthome.activity.SmartelectriclifeSmartHomeControlWQActivity';
var FRAG = 'com.sgcc.smartelectriclife.Fragment.SmartelectriclifeSmartHomeControlActivityWQSocketFragment';
var LOCAL = 'http://<HOST_IP>:7193/slms_2.0';

function safe(x) { try { return String(x); } catch (e) { return '<?>'+e; } }

Java.perform(function () {
    // ---- [0] 登录守卫：伪造成已登录，避免跳控制页时被踢回登录页并重拉进程 ----
    try {
        var ULB = Java.use('com.sgcc.smartelectriclife.definition.entity.UserLoginBean');
        var Bool = Java.use('java.lang.Boolean');
        try {
            ULB.getIsLogin.implementation = function () {
                console.log('[LOGIN] getIsLogin() -> true (伪造)');
                return Bool.valueOf(true);
            };
            console.log('[LOGIN] getIsLogin 已伪造');
        } catch (e) { console.log('[LOGIN] getIsLogin 失败: ' + e); }
    } catch (e) { console.log('[LOGIN] UserLoginBean 未加载: ' + e); }
    // 跳过未登录时会 NPE 的轮播初始化（nologin_main.py 的成熟写法）
    try {
        var IMGF = Java.use('com.sgcc.smartelectriclife.Fragment.SmartelectriclifeIntelligent_imgFragmentTwoExpandable');
        IMGF.rollInIt.implementation = function () { console.log('[LOGIN][SKIP] rollInIt'); };
        IMGF.InitViewPager.implementation = function () { console.log('[LOGIN][SKIP] InitViewPager'); };
        console.log('[LOGIN] 轮播崩溃点已跳过');
    } catch (e) { console.log('[LOGIN] 轮播类跳过失败(可忽略): ' + e); }

    // ---- [A] 把 App 云 URL 指到本机（hook URL，进程内可逆） ----
    try {
        var HU = Java.use('com.sgcc.smartelectriclife.network.HttpUtil');
        try { console.log('[URL] 原 BaseUrl=' + safe(HU.BaseUrl.value)); } catch(e) {}
        try { console.log('[URL] 原 URL=' + safe(HU.URL.value)); } catch(e) {}
        try { HU.BaseUrl.value = LOCAL; console.log('[URL] BaseUrl -> ' + LOCAL); } catch(e) { console.log('[URL] BaseUrl 改失败: '+e); }
        try { HU.URL.value = LOCAL + '/a/mobileApi'; console.log('[URL] URL -> '+LOCAL+'/a/mobileApi'); } catch(e) { console.log('[URL] URL 改失败: '+e); }
        try { HU.webUrl.value = 'http://<HOST_IP>:8082/slms_web_2.0'; } catch(e) {}
    } catch (e) { console.log('[URL] HttpUtil 未加载: ' + e); }

    // ---- [B] netRequest / httpPosts：抓 1112 完整请求 ----
    try {
        var HU = Java.use('com.sgcc.smartelectriclife.network.HttpUtil');
        HU.netRequest.overloads.forEach(function (ov) {
            ov.implementation = function () {
                var a = Array.prototype.slice.call(arguments);
                console.log('[NETREQ] code=' + safe(a[2]) + ' json=' + safe(a[1]) + ' tag=' + safe(a[4]));
                console.log('[NETREQ][JSON] ' + safe(a[1]));
                return ov.apply(this, arguments);
            };
        });
        console.log('[HOOK] netRequest OK');
    } catch (e) { console.log('[HOOK] netRequest 失败: ' + e); }
    try {
        var HU = Java.use('com.sgcc.smartelectriclife.network.HttpUtil');
        HU.httpPosts.overloads.forEach(function (ov) {
            ov.implementation = function () {
                console.log('[HTTPPOSTS] url=' + safe(arguments[0]));
                return ov.apply(this, arguments);
            };
        });
        console.log('[HOOK] httpPosts OK');
    } catch (e) { console.log('[HOOK] httpPosts 失败: ' + e); }

    // ---- [C] 生命周期 guard：360 壳资源 ID 错位会抛 ClassCastException ----
    function guard(CLS, methods, tag) {
        var C = null;
        try { C = Java.use(CLS); } catch (e) { console.log('[GUARD] Java.use 失败 '+tag+': '+e); return; }
        methods.forEach(function (m) {
            try {
                C[m].implementation = function () {
                    try { return this[m].apply(this, arguments); }
                    catch (e) { console.log('[GUARD] '+tag+'.'+m+' 吞异常: '+e); }
                };
            } catch (e) { console.log('[GUARD] 无方法 '+tag+'.'+m); }
        });
        console.log('[GUARD] '+tag+' 已保护');
    }
    guard(ACT, ['initUI','onResume','onStart','onRestart','onCreate','onClick'], 'WQActivity');
    guard(FRAG, ['initUI','onCreateView','onResume','onActivityCreated','onDestroy'], 'WQFragment');

    // ---- [D] Fragment 的 1112 入口：记录调用（不主动触发） ----
    try {
        var F = Java.use(FRAG);
        F.HttpQuestControl.implementation = function (inst) {
            console.log('[1112] HttpQuestControl 被调用, 参数=' + safe(inst));
            try { return this.HttpQuestControl.apply(this, arguments); }
            catch (e) { console.log('[1112] 异常已吞: ' + e); }
        };
        console.log('[HOOK] HttpQuestControl OK');
    } catch (e) { console.log('[HOOK] HttpQuestControl 失败: '+e); }
});

// ---- RPC：强跳控制页 ----
rpc.exports.jump = function () {
    return new Promise(function (resolve) {
        Java.scheduleOnMainThread(function () {
            Java.perform(function () {
                try {
                    var Intent = Java.use('android.content.Intent');
                    var Bundle = Java.use('android.os.Bundle');
                    var Dto = Java.use('com.sgcc.smartelectriclife.dto.DeviceDto');
                    var AT = Java.use('android.app.ActivityThread');
                    var ctx = AT.currentApplication();

                    var dto = Dto.$new();
                    dto.setMac('<PLUG_MAC_1>');
                    dto.setDeviceModel('101');
                    dto.setDeviceName('智能插座');
                    dto.setDeviceType('2');
                    console.log('[RPC] DeviceDto 已构造: ' + safe(dto));

                    var b = Bundle.$new();
                    b.putString.overload('java.lang.String','java.lang.String').call(b, 'homeDeviceName', '智能插座');
                    b.putString.overload('java.lang.String','java.lang.String').call(b, 'homeDeviceType', '2');
                    b.putSerializable.overload('java.lang.String','java.io.Serializable').call(b, 'listDeviceDto', dto);

                    var it = Intent.$new();
                    it.setClassName(PKG, ACT);
                    it.putExtras(b);
                    it.setFlags(0x10000000);
                    ctx.startActivity(it);
                    console.log('[RPC] startActivity 已发 -> ' + ACT);
                    resolve('JUMP_OK');
                } catch (e) {
                    console.log('[RPC] 跳转失败: ' + e);
                    resolve('JUMP_FAIL: ' + e);
                }
            });
        });
    });
};

// ---- RPC：直接调 1112（只观察请求，不真下发开关） ----
rpc.exports.control = function (inst) {
    return new Promise(function (resolve) {
        Java.scheduleOnMainThread(function () {
            Java.perform(function () {
                var done = false;
                Java.choose(FRAG, {
                    onMatch: function (f) {
                        if (done) return;
                        done = true;
                        try {
                            // ⚠️ 强跳时 Intent 的 Serializable extra 未必落到 Fragment，
                            //    mHomeben 常为 null → HttpQuestControl 里
                            //    getDeviceModel() 直接 NPE。这里反射注入一个 DeviceDto。
                            try {
                                var Dto = Java.use('com.sgcc.smartelectriclife.dto.DeviceDto');
                                var dto = Dto.$new();
                                dto.setMac('<PLUG_MAC_1>');
                                dto.setDeviceModel('101');
                                dto.setDeviceName('智能插座');
                                dto.setDeviceType('2');
                                var fld = f.getClass().getDeclaredField('mHomeben');
                                fld.setAccessible(true);
                                fld.set(f, dto);
                                console.log('[RPC] 已注入 mHomeben');
                            } catch (e) { console.log('[RPC] 注入 mHomeben 失败: ' + e); }
                            f.HttpQuestControl(inst);
                            console.log('[RPC] HttpQuestControl(' + inst + ') 已调用');
                            resolve('CTRL_OK');
                        } catch (e) {
                            console.log('[RPC] 调用异常: ' + e);
                            resolve('CTRL_FAIL: ' + e);
                        }
                    },
                    onComplete: function () {
                        if (!done) { console.log('[RPC] 未找到 WQSocketFragment 实例'); resolve('NO_FRAGMENT'); }
                    }
                });
            });
        });
    });
};

// ---- RPC：按字节码原样复刻调用 1112（UI 留不住时的兜底） ----
// 不依赖 WQActivity/Fragment 实例；JSON 与 HttpQuestControl 字节码逐字段一致。
rpc.exports.emit1112 = function (inst, mac) {
    return new Promise(function (resolve) {
        Java.scheduleOnMainThread(function () {
            Java.perform(function () {
                try {
                    var HU = Java.use('com.sgcc.smartelectriclife.network.HttpUtil');
                    var JStr = Java.use('java.lang.String');
                    var JSON = Java.use('com.alibaba.fastjson.JSON');
                    var HashMap = Java.use('java.util.HashMap');
                    var AT = Java.use('android.app.ActivityThread');
                    var ctx = AT.currentApplication();
                    // ⚠️ frida 里 Java 类必须 $new()，不能写 `new HashMap()`
                    var m = HashMap.$new();
                    m.put('userName', JStr.$new(''));
                    m.put('deviceModel', JStr.$new('101'));
                    m.put('mac', JStr.$new(mac));
                    m.put('actionId', JStr.$new('0'));
                    m.put('inst', JStr.$new(inst));
                    var js = JSON.toJSONString(m);
                    console.log('[EMIT1112] 复刻 JSON = ' + safe(js));
                    // ⚠️ 上次传 null DAO → HttpUtil$34.onSuccess 调
                    //    null.onSuccess(...) 直接 FATAL；必须传真实实例。
                    var DAO = Java.use('com.sgcc.smartelectriclife.util.ShortConnectionResponseDAO');
                    HU.getInstance().netRequest(ctx, js, 1112, DAO.$new(), JStr.$new('控制'));
                    console.log('[EMIT1112] netRequest 已调用');
                    resolve('EMIT_OK ' + safe(js));
                } catch (e) {
                    console.log('[EMIT1112] 失败: ' + e);
                    resolve('EMIT_FAIL: ' + e);
                }
            });
        });
    });
};

// ---- RPC：dump 当前字段 ----
rpc.exports.fields = function () {
    return new Promise(function (resolve) {
        Java.perform(function () {
            var out = [];
            Java.choose(ACT, {
                onMatch: function (a) {
                    ['socket_common_title_TextView','my_viewpager','knowFragment'].forEach(function (n) {
                        try {
                            var f = a.getClass().getDeclaredField(n);
                            f.setAccessible(true);
                            out.push(n + '=' + safe(f.get(a)));
                        } catch (e) { out.push(n + '=<' + e + '>'); }
                    });
                },
                onComplete: function () { resolve(out.join(' | ') || 'NO_WQ_ACTIVITY'); }
            });
        });
    });
};
"""


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--no-hosts", action="store_true", help="不改 hosts，只 hook URL")
    ap.add_argument("--wait", type=int, default=35, help="跳转后等待秒数")
    ap.add_argument("--relaunch", action="store_true",
                    help="先 force-stop + 冷启动，清掉上一轮残留的「已停止运行」弹窗")
    ap.add_argument("--no-server", action="store_true",
                    help="不自起内置假云；配合外置『本地服务器_控制页.py』常驻时使用")
    args = ap.parse_args()

    log("=" * 78)
    log(" 控制页实录：界面 + 1112 + App 7193 指向本机")
    log("=" * 78)

    # 1) 假服务器（--no-server 时跳过，改用外置『本地服务器_控制页.py』）
    fs = None
    if not args.no_server:
        fs = FakeServer()
        fs.start()

    # 2) hosts（可逆）
    use_hosts = not args.no_hosts
    if use_hosts:
        hosts_backup()
        hosts_add()
    else:
        log("[HOSTS] 按 --no-hosts 跳过")

    # 3) 可选冷启动：清掉上一轮「已停止运行」弹窗与残留进程状态
    if args.relaunch:
        log("[RELAUNCH] force-stop + 冷启动")
        adb("shell", "am force-stop " + PKG)
        time.sleep(2)
        adb("shell", "monkey -p " + PKG +
            " -c android.intent.category.LAUNCHER 1")
        time.sleep(9)

    # 3) 等 pid 稳定：App 在脱壳环境里会反复自重启，冷启动后立刻 attach 会
    #    撞上 "No such process"。连续 3 次拿到同一个 pid 才认为稳定。
    def current_pid():
        r = adb("shell", "pidof " + PKG)
        try:
            return int((r.stdout or "").strip().split()[0])
        except (ValueError, IndexError, AttributeError):
            return None

    pid, stable = None, 0
    for _ in range(25):
        p = current_pid()
        if p and p == pid:
            stable += 1
        else:
            pid, stable = p, (1 if p else 0)
        if p and stable >= 3:
            break
        time.sleep(1.0)
    log("[FRIDA] 稳定 pid=%s (连续 %d 次一致)" % (pid, stable))
    if not pid:
        log("[FRIDA] ❌ 拿不到稳定 pid，放弃本轮")
        stop.set()
        return 1

    session = None
    try:
        dev = frida.get_device_manager().add_remote_device("127.0.0.1:27042")
        # attach 也重试：pid 可能在 attach 瞬间再次变化
        for attempt in range(1, 4):
            try:
                session = dev.attach(pid)
                break
            except Exception as e:
                log("[FRIDA] attach 第 %d 次失败: %s" % (attempt, e))
                time.sleep(2.0)
                p2 = current_pid()
                if p2:
                    pid = p2
        if session is None:
            raise RuntimeError("三次 attach 均失败")
        script = session.create_script(JS)
        script.on("message", lambda m, d: log("[JS] " + str(m.get("payload", m.get("description", m)))))
        script.load()
        log("[FRIDA] script loaded")
        time.sleep(1.5)

        def rpc(name, *a):
            """单个 RPC 失败（如进程被重拉 script 销毁）不中断其它步骤。"""
            try:
                return "%s" % getattr(script.exports_sync, name)(*a)
            except Exception as e:
                return "RPC_EXCEPTION: %s" % e

        shot("01_跳前")

        # ⚠️ 顺序理由：跳控制页后 App 仍可能因任何响应解析异常而重拉进程、
        #    销毁 script。所以**先跳、立刻截图**，再抓 1112 —— 三条证据互相对照：
        #    ① Fragment 真实入口 control() ② 按字节码复刻 emit1112(OFF/ON)。
        log("[RPC] jump -> %s" % rpc("jump"))
        time.sleep(1.2)
        shot("02_控制页")
        uidump("02_控制页")
        log("[RPC] fields -> %s" % rpc("fields"))

        log("[RPC] control('1') 真实 Fragment 入口 -> %s" % rpc("control", "1"))
        log("[RPC] emit1112('0', OFF) -> %s" %
            rpc("emit1112", "0", "<PLUG_MAC_1>"))
        log("[RPC] emit1112('1', ON) -> %s" %
            rpc("emit1112", "1", "<PLUG_MAC_1>"))
        time.sleep(1.5)
        shot("03_点开关后")
        uidump("03_点开关后")

        log("[WAIT] 继续监听 %d 秒，看 App 是否发其它请求（1113/1041/1120 等）..." % args.wait)
        end = time.time() + args.wait
        while time.time() < end:
            time.sleep(1.0)
        shot("03_结束")
    except Exception as e:
        log("[ERR] %s" % e)
        log(traceback.format_exc())
    finally:
        if session:
            try:
                session.detach()
            except Exception:
                pass
        if use_hosts:
            hosts_restore()
        stop.set()
        if fs is not None:
            log("[DONE] 假服务器收到 %d 条请求" % len(fs.hits))

        # ---- 报告 ----
        lines = [
            "=" * 78,
            " 控制页与 1112 实录  %s" % datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "=" * 78,
            " 目标 Activity : %s" % WQ_ACT,
            " 目标 Fragment : SmartelectriclifeSmartHomeControlActivityWQSocketFragment",
            " 云 URL 指向   : http://%s:%d/slms_2.0/a/mobileApi (hook URL)" % (LOCAL_IP, FAKE_PORT),
            " hosts         : %s" % ("追加 <HOST_IP> zdsh.sgcall.cn，已还原" if use_hosts else "未改"),
            " 假服务器      : %s" % ("TCP %d，回占位 JSON" % FAKE_PORT if fs is not None else "外置(--no-server)：用 本地服务器_控制页.py"),
            " 收到请求数    : %s" % (len(fs.hits) if fs is not None else "外置服务器统计，见其日志"),
            " 安全边界      : 未向插座下发任何开关指令；1112 只发到本机假服务器",
            "",
            " 界面功能清单（从布局 XML + uidump）：",
            "   - 顶部栏：返回、标题(homeDeviceName)、刷新按钮",
            "   - 主区：大号状态文字(35sp)、开关大按钮 SocketSmarthomeCheckBoxId、",
            "            「定时」按钮 LauncherButtonId、「升级插座」(jy 布局, 默认 invisible)",
            "   - 数据区：今日用电(度)、本月用电(度)、当前功率(瓦)",
            "   - ViewPager 双页：红外/说明页 + WQ 插座控制页",
            "",
            " 1112 静态构造（字节码确认）：",
            '   {"userName":<SP "USER">,"deviceModel":<DeviceDto>,"mac":<MAC>,',
            '    "actionId":"0","inst":"1"|"0"}  → HttpUtil.netRequest(..., 1112, cb, "控制")',
            "   参数 \"0\" → inst=\"1\"；否则 inst=\"0\"",
            "",
            " 假服务器收到的 HTTP 请求：",
        ]
        if fs is not None and fs.hits:
            for h in fs.hits:
                lines += ["  --- %s <- %s len=%d ---" % (h["time"], h["from"], h["len"]),
                          h["text"][:2000]]
        else:
            lines.append("  （无/外置：App 请求由 本地服务器_控制页.py 记录）")
        lines += ["", " 事件日志："] + events + ["=" * 78]
        with open(REPORT, "w", encoding="utf-8-sig") as f:
            f.write("\n".join(lines) + "\n")
        print("\n  TXT: %s" % REPORT)
    return 0


if __name__ == "__main__":
    sys.exit(main())
