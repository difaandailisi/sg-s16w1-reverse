#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
补「缺的步骤」：让 App 自己的 native 库把各配网分支发一遍真实包，tcpdump 抓下来。

背景：此前只有 easyConfig(博联) 用 frida RPC + pcap 逐字节验证过（cap_real.pcap）。
      zhiXinConfig / jingYiBound / wanqian / startBound 四条全是静态反编译推断，
      Python 脚本从未与 App 真实发包比对过 —— 这就是之前让用户白试的根因。

用法：
  python 抓分支真实发包.py <分支> [ssid] [密码] [秒数]
分支：easyConfig | zhiXinConfig | jingYiBound | wanqian | startBound
输出：apk_reverse/branch_<分支>.pcap + 控制台 UDP 包统计（目的IP/端口/长度序列）

注意：每条单独冷启动 App 以隔离发包，避免前一条的 75~120s 线程污染后一条。
"""
import frida
import time
import sys
import os
import subprocess

ADB = "<LDPLAYER_HOME>/adb.exe"


def _pick_dev():
    """雷电4 实例端口会变（emulator-5554 / 127.0.0.1:5555），不再写死。"""
    try:
        r = subprocess.run([ADB, "devices"], capture_output=True, timeout=10)
        devs = [l.split()[0] for l in r.stdout.decode("utf-8", "ignore").splitlines()
                if len(l.split()) >= 2 and l.split()[1] == "device"]
        for d in devs:
            if "5554" in d:
                return d
        return devs[0] if devs else "emulator-5554"
    except Exception:
        return "emulator-5554"


DEV = _pick_dev()
PKG = "com.sgcc.smartelectriclife.perfect"
PROC = "智电生活"
ACT = "com.sgcc.smartelectriclife.equipment.activity.SmartelectriclifeRquipmentAppendActivity"
HERE = os.path.dirname(os.path.abspath(__file__))

BRANCH = sys.argv[1] if len(sys.argv) > 1 else "zhiXinConfig"
SSID = sys.argv[2] if len(sys.argv) > 2 else "<TEST_WIFI_SSID>"
PWD = sys.argv[3] if len(sys.argv) > 3 else "<TEST_WIFI_PASSWORD>"
SECONDS = int(sys.argv[4]) if len(sys.argv) > 4 else 25

REMOTE = "/sdcard/branch_%s.pcap" % BRANCH
LOCAL = os.path.join(HERE, "branch_%s.pcap" % BRANCH)


def adb(*a):
    return subprocess.run([ADB, "-s", DEV] + list(a), capture_output=True)


JS = r"""
Java.perform(function () {
    var C = Java.use('__ACT__');

    // 360 壳资源 ID 错位导致 initUI 抛 ClassCastException，吞掉以便 Activity 能存活
    ['initUI', 'onResume', 'onStart', 'initView'].forEach(function (m) {
        try {
            C[m].implementation = function () {
                try { return this[m](); }
                catch (e) { console.log('[SKIP] ' + m + ': ' + e); }
            };
        } catch (e) {}
    });

    function setF(obj, name, val) {
        try {
            var c = obj.getClass();
            while (c !== null) {
                try {
                    var f = c.getDeclaredField(name);
                    f.setAccessible(true);
                    f.set(obj, val);
                    return true;
                } catch (e) { c = c.getSuperclass(); }
            }
        } catch (e) {}
        console.log('[setF] 未能设置字段 ' + name);
        return false;
    }

    rpc.exports.trigger = function (branch, ssid, pwd) {
        var hit = false;
        Java.choose('__ACT__', {
            onMatch: function (inst) {
                hit = true;
                console.log('[RPC] 找到 Activity 实例，分支=' + branch);
                try {
                    // 脱壳环境 initUI 抛 ClassCastException，所有 EditText 字段为 null。
                    // 补两个 EditText 并写入 ssid/pwd。
                    // frida 坑：setText(JS string) 与 .overload('java.lang.CharSequence')
                    // 都报 "argument types do not match"；本环境只暴露
                    // setText(CharSequence, TextView$BufferType) 两参数重载，
                    // 故首选两参数写法，失败再走 Java 反射 Method.invoke。
                    function setEdit(et, s) {
                        var JStr = Java.use('java.lang.String');
                        try {
                            var BT = Java.use('android.widget.TextView$BufferType');
                            et.setText(JStr.$new(s), BT.NORMAL.value);
                            return true;
                        } catch (err) {}
                        try {
                            var CS = Java.use('java.lang.CharSequence');
                            var TV = Java.use('android.widget.TextView');
                            var m = TV.class.getDeclaredMethod(
                                'setText', Java.array('java.lang.Class', [CS.class]));
                            m.setAccessible(true);
                            m.invoke(et, Java.array('java.lang.Object', [JStr.$new(s)]));
                            return true;
                        } catch (err2) {}
                        return false;
                    }
                    // wanqian_peizhi / jingYiBound / startBound 内部会创建 Handler /
                    // Dialog，frida RPC 线程没有 Looper → 必须调度到主线程。
                    function onMain(fn, tag) {
                        try {
                            Java.scheduleOnMainThread(function () {
                                try { fn(); console.log('[RPC] ' + tag + ' 主线程返回'); }
                                catch (e) { console.log('[RPC] ' + tag + ' 主线程异常: ' + e); }
                            });
                        } catch (e) {
                            console.log('[RPC] scheduleOnMainThread 不可用: ' + e);
                            try { fn(); } catch (e2) { console.log('[RPC] 直接调用异常: ' + e2); }
                        }
                    }
                    var ET = Java.use('android.widget.EditText');
                    var e1 = ET.$new(inst);
                    var e2 = ET.$new(inst);
                    console.log('[RPC] setEdit: ssid=' + setEdit(e1, ssid) +
                                ' pwd=' + setEdit(e2, pwd));
                    setF(inst, 'editText_wifiId', e1);
                    setF(inst, 'editText_wifiPWDId', e2);

                    if (branch === 'easyConfig') {
                        inst.easyConfig(ssid, pwd, 1, null);
                    } else if (branch === 'zhiXinConfig') {
                        inst.zhiXinConfig(ssid, pwd, 1, null);
                    } else if (branch === 'jingYiBound') {
                        onMain(function () { inst.jingYiBound(ssid, pwd, 1, null); }, 'jingYiBound');
                    } else if (branch === 'wanqian') {
                        onMain(function () { inst.wanqian_peizhi(); }, 'wanqian');
                    } else if (branch === 'startBound') {
                        onMain(function () { inst.startBound(); }, 'startBound');
                    } else {
                        console.log('[RPC] 未知分支 ' + branch);
                    }
                    console.log('[RPC] 调用返回');
                } catch (e) {
                    console.log('[RPC] 异常: ' + e);
                    try { console.log('[RPC] ' + e.stack); } catch (e2) {}
                }
            },
            onComplete: function () { if (!hit) console.log('[RPC] 未找到 Activity 实例'); }
        });
        return hit;
    };

    console.log('[OK] hooks 就绪, 分支=' + '__BRANCH__');
});
""".replace('__ACT__', ACT).replace('__BRANCH__', BRANCH)


def analyze(path):
    """调用独立解析器（支持 LINUX_SLL / EN10MB），避免再误判 Android tcpdump 链路层。

    2026-11-12 修：原内嵌解析器只认 Ethernet（frame[12:14]==0x0800），
    而 tcpdump -i any 在雷电里生成 LINUX_SLL（linktype 113，头 16 字节），
    首轮因此误报「UDP 包总数: 0」。统一交给 对照真实发包.py 处理。
    """
    util = os.path.join(HERE, '对照真实发包.py')
    if not os.path.exists(util):
        print('  找不到对照真实发包.py，跳过分析')
        return
    subprocess.run([sys.executable, util, path, '--ip-seq', '--hex', '16'])


def main():
    adb('forward', 'tcp:27042', 'tcp:27042')  # frida-server 端口常被清空，每次先补
    print('=== 分支 %s, SSID=%s, 时长=%ds ===' % (BRANCH, SSID, SECONDS), flush=True)

    print('[1] 冷启动 App（隔离上一分支残留线程）', flush=True)
    adb('shell', 'am', 'force-stop', PKG)
    time.sleep(1.5)
    adb('shell', 'monkey', '-p', PKG, '-c', 'android.intent.category.LAUNCHER', '1')
    time.sleep(9)

    print('[2] 启动 tcpdump', flush=True)
    adb('shell', 'rm', '-f', REMOTE)
    cap = subprocess.Popen([ADB, '-s', DEV, 'shell', 'tcpdump', '-i', 'any',
                            '-U', '-s', '0', '-w', REMOTE, 'udp'],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(1.5)

    print('[3] frida attach + hooks', flush=True)
    dev = frida.get_device_manager().add_remote_device('127.0.0.1:27042')
    session = dev.attach(PROC)
    script = session.create_script(JS)
    script.on('message', lambda m, d: print('  [JS]', m.get('payload', m.get('description', m)), flush=True))
    script.load()
    time.sleep(1.5)

    print('[4] 打开配网页（让 Activity 实例存在）', flush=True)
    adb('shell', 'am', 'start', '-n', PKG + '/' + ACT)
    time.sleep(9)

    print('[5] RPC 触发 %s' % BRANCH, flush=True)
    if hasattr(script, 'exports_sync'):
        ok = script.exports_sync.trigger(BRANCH, SSID, PWD)
    else:
        ok = script.exports.trigger(BRANCH, SSID, PWD)
    print('  trigger =', ok, flush=True)

    print('[6] 抓包 %d 秒 ...' % SECONDS, flush=True)
    time.sleep(SECONDS)

    print('[7] 停 tcpdump 并 pull', flush=True)
    adb('shell', 'pkill', 'tcpdump')
    time.sleep(1)
    try:
        cap.terminate()
    except Exception:
        pass
    r = subprocess.run([ADB, '-s', DEV, 'pull', REMOTE, LOCAL], capture_output=True)
    print('  ', r.stdout.decode('utf-8', 'ignore').strip(), flush=True)
    print('  ', r.stderr.decode('utf-8', 'ignore').strip(), flush=True)

    print('[8] 分析真实发包', flush=True)
    analyze(LOCAL)
    try:
        session.detach()
    except Exception:
        pass
    print('=== 完成，pcap: %s ===' % LOCAL, flush=True)


if __name__ == '__main__':
    main()
