#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
现实插座「逐项试单」调度器 —— 一条一条试，不留猜测、不留空白
================================================================
背景（详见 apk_reverse/必读_配网章程_全分支协议与逐项试单.md）：

  App 内没有 SG-S16W1 型号字符串，铭牌 -> eletype 静态无法确定；
  ROOT 脱壳环境里配网页控件全 null、点「配置」不触发任何分支；
  pcap 抓到 15000 只是 hook easyConfig 直接 RPC，绕过了分流。
  => 唯一能判定「现实插座到底走哪条」的办法，就是把 5 条分支各试一次。

本脚本不判断谁对谁错、不排除任何分支（含 zhixian/智芯），只负责：
  ① 列全部分支 + 每条协议 + 脚本中要插入什么
  ② 按编号启动对应脚本（用 App 字节码还原过的实现）
  ③ 把每次试的结果写进 试单记录.csv，避免试乱/忘记

用法（PowerShell 里参数直接写实际值，不要用 < > 尖括号——会被当成重定向符报错）：
  python 配网逐项试单.py "你的WiFi名" "你的WiFi密码" [WLAN_IP]
  不带参数则用脚本内默认值（须与当前连接的 WiFi 一致）。
  进入菜单后输入编号即可；每次只跑一条，跑完记录结果再选下一条。

  网卡环境（都由「先自动检测当前状态」开始，再要求确认）：
    [6] 配网前：禁用 vEthernet (Default Switch) + 以太网，只留 WLAN
    [7] 配网后：启用这两张卡，恢复正常上网
  ⚠️ 切换网卡需要管理员权限；非管理员时脚本会打印可粘贴的命令，不会硬来。

  调试 TXT 与运行自检（2026-11-12 补齐，不改变任何协议脚本/试单流程）：
    每次 [1-5] 试单外层自动包裹一层自检，产出 配网调试自检_<时间戳>.txt
    与固定副本 配网调试自检_最新.txt，逐项给出状态 + 判定依据：
      [1] 调试 TXT 是否有   [2] 发包是否成功发出   [3] 是否被拦截/阻断
      [4] 新插座设备是否上线 [5] 插座是否可能生成 AP 热点（快闪前后两次扫网对比）
    自检完全只读、不改协议子进程、不抓包；异常时只告警，不阻断原有试单。
    [s] 可单独跑一次即时自检，[a] 可单独做 AP 热点前后扫网对比。
"""
import csv
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
RECORD = os.path.join(HERE, '试单记录.csv')

# 自检模块：只做增强，import 失败也不能影响原有试单功能
try:
    sys.path.insert(0, HERE)
    from 配网自检 import SelfCheck, standalone, ap_compare_cli
    _HAS_SELFCHECK = True
    _SELFCHECK_IMPORT_ERROR = ''
except Exception as _e:   # 模块缺失 / 编码问题 / 依赖异常，都降级为「无自检」
    SelfCheck = None
    standalone = ap_compare_cli = None
    _HAS_SELFCHECK = False
    _SELFCHECK_IMPORT_ERROR = '%s: %s' % (type(_e).__name__, _e)

# ③ 瑞昱 --replay 专用：2026-11-12 用真实 WiFi 凭据让 App 自己重抓的 pcap（65 包/轮）。
# 不带 --replay 时脚本走「结构推断」模式，密文由脚本自己算，从未与 App 真实密文对照过 —— 别用。
REPLAY_PCAP = os.path.normpath(os.path.join(HERE, '..', 'apk_reverse', 'branch_wanqian.pcap'))
REPLAY_CRED = ('<WIFI_SSID>', '<WIFI_PASSWORD>')

SSID = sys.argv[1] if len(sys.argv) > 1 else '<WIFI_SSID>'
PASSWORD = sys.argv[2] if len(sys.argv) > 2 else '<WIFI_PASSWORD>'
WLAN_IP = sys.argv[3] if len(sys.argv) > 3 else ''

# (编号, App分支, 底层方法, 协议/端口, 脚本, 要插入的参数, 脚本状态)
TRIALS = [
    (1, 'broadlink / 智能插座10A', 'bolian_peizhi() -> easyConfig() -> NetworkAPI.deviceEasyConfig',
     '博联 EasyConfig  UDP 15000  同步包 5/25  L=50+8i+v',
     '博联easyconfig配网_实测修正版.py',
     'SSID、密码、网关IP、timeout=75、body=[总长,校验和,SSID,0,PWD,0]、校验和=(总长+ΣSSID+ΣPWD)&0xFF',
     'OK(pcap逐字节验证)'),

    (2, 'zhixin / 智能插座16A  ← 未排除', 'zhixian() -> zhiXinConfig() -> EasySdk.Start()',
     '精易 EasySdk  UDP 组播 228.<i>.<b1>.<b2>:12345  包长150  + 广播魔数 55555',
     '智芯EasySdk配网.py',
     'SSID、密码、data=pwd+0x00+ssid、psk_len(16..128)、AES-ECB密钥342a072c1c393c56202c092f1b603631、每包间隔10ms、75秒',
     'OK(本轮字节码还原)'),

    (3, 'wanqian / 新版插座', 'wanqian_peizhi() -> ABSimpleConfig.startConfig() -> SCLibrary',
     '瑞昱 SimpleConfig  UDP 8863->18864  组播239.<i>.<b1>.<b2>  载荷长度=i',
     '瑞昱simpleconfig配网.py',
     '【首选】直接重放 App 用真实凭据发的包（65 包/轮，按 IP 第2段自动检测轮长）；'
     'pcap 用 抓分支真实发包.py wanqian "<SSID>" "<密码>" 10 生成。'
     '不带 --replay 则走结构推断（AES-KW/TLV 密文未与真实对照过，不推荐）',
     'OK(pcap结构逐字节验证/首选--replay)'),

    (4, 'jingyi / 智能红外插座10A', 'jingyi_peizhi() -> jingYiBound() -> startBound()',
     '乐鑫 EspTouch  EsptouchTask(ssid,bssid,pwd,false,ctx).executeForResults(1) + UDP 7788 回包',
     '(PC 脚本未实现)',
     'SSID、AP BSSID、密码、isSsidHidden=false、UDP 7788 监听、设备回包{devSn,address,port}、'
     '回送{domain:180.150.187.99,port:80,seed,devSn}、sendSeed(deviceModel=101)、RequirementHttp(deviceModel=104)',
     '参数已还原，脚本待补(真机App可直接跑)'),

    (5, 'startBound / 乐鑫直连', 'startEsptouch() + startUdpReceiver()',
     '同上 EspTouch（App 另有独立入口）',
     '(PC 脚本未实现)',
     '同第 4 条；另需 StartPoll() 每 5 秒轮询、MyCount 120 秒倒计时',
     '参数已还原，脚本待补'),
]


def print_trials():
    print('\n' + '=' * 78)
    print('  试单清单（全部保留，不排除任何分支）')
    print('=' * 78)
    for (no, branch, method, proto, script, params, status) in TRIALS:
        print('\n  [%d] %s' % (no, branch))
        print('      调用   : %s' % method)
        print('      协议   : %s' % proto)
        print('      脚本   : %s   [%s]' % (script, status))
        print('      要插入 : %s' % params)
    print('\n' + '=' * 78)


def read_records():
    if not os.path.exists(RECORD):
        return []
    with open(RECORD, 'r', encoding='utf-8-sig', newline='') as f:
        return list(csv.reader(f))


def add_record(no, branch, verdict, note):
    new = not os.path.exists(RECORD)
    with open(RECORD, 'a', encoding='utf-8-sig', newline='') as f:
        w = csv.writer(f)
        if new:
            w.writerow(['时间', '编号', '分支', '协议脚本', '结果(灯/上线)', '备注'])
        w.writerow([time.strftime('%Y-%m-%d %H:%M:%S'), no, branch,
                    TRIALS[no - 1][4], verdict, note])
    print('\n  ✅ 已写入 %s' % RECORD)


def netenv(mode):
    """调用网卡环境.py：先检测当前网卡状态，再让用户确认切换。

    mode = 'config'  → 禁用 vEthernet / 以太网，只留 WLAN（配网前）
    mode = 'restore' → 启用两张卡，恢复正常上网（配网后）
    """
    path = os.path.join(HERE, '网卡环境.py')
    if not os.path.exists(path):
        print('  ❌ 找不到 %s' % path)
        return
    print('\n  >>> 网卡环境（%s）：脚本会先自动检测当前状态，再要求确认 <<<' % mode)
    try:
        subprocess.call([sys.executable, path, mode], cwd=HERE)
    except KeyboardInterrupt:
        print('\n  已中断')


def _print_selfcheck(sc):
    """把自检 5 项状态、异常项依据与 TXT 路径打到终端，方便当场核对。"""
    print('  [自检] %s' % sc.summary_line())
    print('  [自检] 调试 TXT: %s' % sc.path)
    print('  [自检] 最新副本: %s' % os.path.join(HERE, '配网调试自检_最新.txt'))
    print('  [自检] 5 项状态:')
    for name, status, basis, anomaly in sc.items:
        print('         %-30s %-10s %s'
              % (name, status, '← 异常项' if anomaly else ''))
    bad = [x for x in sc.items if x[3]]
    if bad:
        print('  [自检] 异常项判定依据（完整依据见 TXT 第二节）:')
        for name, status, basis, _a in bad:
            print('         ⚠ %s [%s]' % (name, status))
            for b in basis[:3]:
                print('            · %s' % b)


def run_one(no):
    if no < 1 or no > len(TRIALS):
        print('  [!] 无效编号')
        return
    (_, branch, method, proto, script, params, status) = TRIALS[no - 1]
    print('\n' + '-' * 78)
    print('  试单 [%d] %s' % (no, branch))
    print('  调用 : %s' % method)
    print('  协议 : %s' % proto)
    print('  插入 : %s' % params)
    print('  状态 : %s' % status)
    print('-' * 78)

    # ---- 自检基线（快闪前 #1）：仅外层包裹，不改动下面任何协议脚本调用 ----
    sc = None
    if _HAS_SELFCHECK:
        try:
            sc = SelfCheck('试单[%d] %s' % (no, branch))
            print('\n  [自检] 采集快闪前基线（扫网 #1 / UDP 计数 / ARP / 组播探针）...')
            sc.begin()
            print('  [自检] %s' % sc.summary_line())
        except Exception as e:
            print('  [自检] ⚠️ 基线采集失败（不影响试单继续）: %s' % e)
            sc = None

    if script.startswith('('):
        print('\n  ⚠️ 这条的 PC 脚本还没写（参数已在上面列全）。')
        print('     两条路：① 用真机/模拟器 App 走 jingyi 分类跑一遍；')
        print('             ② 按上面参数补一个 EspTouch 脚本。')
        print('     仍然可以记录本次人工试的结果，别跳过这条。')
    else:
        path = os.path.join(HERE, script)
        if not os.path.exists(path):
            print('  ❌ 找不到脚本: %s' % path)
            return
        # 三份脚本第 3 个参数语义不同，按分支显式对齐（见各自 sys.argv）：
        #   ① 博联 argv[3] = 无线网卡「名」（不是 IP）→ 不传，交给脚本自动检测
        #   ② 智芯 argv[3] = 秒数、argv[4] = WLAN_IP
        #   ③ 瑞昱 argv[3] = 本机 WLAN IP
        cmd = [sys.executable, path, SSID, PASSWORD]
        if no == 2 and WLAN_IP:
            cmd += ['75', WLAN_IP]
        elif no == 3:
            if WLAN_IP:
                cmd.append(WLAN_IP)
            # ③ 瑞昱：优先精确重放 App 真实发包；推断模式的 b1/b2 密文从未验证过。
            if os.path.exists(REPLAY_PCAP):
                cmd += ['--replay', REPLAY_PCAP]
                print('      ③ 已附加 --replay：%s' % REPLAY_PCAP)
                if (SSID, PASSWORD) != REPLAY_CRED:
                    print('      ⚠️ 该 pcap 是用 %s / %s 抓的，与本次参数不一致！' % REPLAY_CRED)
                    print('         插座只会去连 pcap 里的 WiFi。请按当前凭据重抓：')
                    print('         cd ../apk_reverse && python 抓分支真实发包.py wanqian "%s" "%s" 10'
                          % (SSID, PASSWORD))
            else:
                print('      ⚠️ 未找到 %s，回退「结构推断」模式（密文未验证，成功率低）' % REPLAY_PCAP)
        if no == 1:
            print('      注：博联脚本第 3 参数是「无线网卡名」而非 IP，此处不传，由脚本自动检测；')
            print('          若要手动指定，单独跑：python 博联easyconfig配网_实测修正版.py "WiFi名" "密码" "WLAN"')
        print('\n  >>> 插座长按到蓝灯持续快闪后按回车开始（脚本内会再等一次回车）')
        input('      按回车启动... ')
        # 此刻用户已长按到快闪 → 采「快闪态」扫网，作为 AP 判定 #2
        if sc:
            try:
                print('  [自检] 采一次「快闪态」扫网（AP 判定 #2）...')
                sc.mark_ap_after()
            except Exception as e:
                print('  [自检] ⚠️ 快闪态扫网失败（AP 判定退回试单后对比）: %s' % e)
        print('  启动: %s\n' % ' '.join(cmd))
        try:
            rc = subprocess.call(cmd, cwd=HERE)
            print('\n  脚本退出码: %d' % rc)
        except KeyboardInterrupt:
            print('\n  已中断')
            rc = None
        if sc:
            try:
                print('\n  [自检] 试单后复测（扫网 #3 / UDP 计数 / ARP）...')
                sc.end(script_rc=rc, settle=1.0)
                _print_selfcheck(sc)
            except Exception as e:
                print('  [自检] ⚠️ 复测失败（不影响记录）: %s' % e)

    # 4/5 分支没有协议脚本，也要出一份完整自检报告
    if sc and not sc.complete:
        try:
            sc.end(script_rc=None, note='该分支无 PC 协议脚本，未实际发包')
            _print_selfcheck(sc)
        except Exception as e:
            print('  [自检] ⚠️ 自检收尾失败: %s' % e)

    print('\n  请判定本次结果：')
    print('    [a] 蓝灯变化/设备上线  → 配网成功（这条就是真协议）')
    print('    [b] 蓝灯一直快闪      → 该分支不匹配')
    print('    [c] 没跑/中断          → 只标记待重试')
    v = input('  输入 a/b/c（默认 c）: ').strip().lower()
    verdict = {'a': '成功/灯变', 'b': '失败/一直快闪', 'c': '未完成'}.get(v, '未完成')
    note = input('  备注（可空，例如「拔了网线」「2.4G」）: ').strip()
    if sc:
        tag = '自检TXT=%s' % os.path.basename(sc.path)
        note = (note + ' | ' + tag) if note else tag
    add_record(no, branch, verdict, note)


def main():
    print('=' * 78)
    print('  现实插座配网 · 逐项试单调度器')
    print('=' * 78)
    print('  SSID   : %s' % SSID)
    print('  密码   : %s' % PASSWORD)
    print('  WLAN IP: %s' % (WLAN_IP or '脚本自动检测'))
    print('  Python : %s' % sys.executable)
    try:
        import cryptography  # noqa: F401
        print('  依赖   : cryptography ✅（②③ 需要）')
    except ImportError:
        print('  依赖   : ❌ 当前解释器缺 cryptography，②③ 会失败；请改用 c:\\python314\\python.exe 运行')
    print('  自检   : %s' % ('✅ 每次试单自动生成调试 TXT + 5 项运行自检'
                              if _HAS_SELFCHECK else
                              '❌ 不可用（%s）' % _SELFCHECK_IMPORT_ERROR))
    print('  记录   : %s' % RECORD)
    print('  原则   : 5 条分支全部保留，不因说明书文案/按钮外形排除任何一条。')
    print('           每条只跑一次，跑完立刻记结果，成功即停。')
    print('=' * 78)

    while True:
        print('\n  [0] 看完整试单清单   [r] 看已记录结果   [1-5] 跑某条')
        print('      [6] 网卡检测→切配网模式   [7] 恢复网卡正常上网')
        print('      [s] 即时自检(生成调试TXT)  [a] AP热点前后扫网对比   [q] 退出')
        c = input('  选择: ').strip().lower()
        if c == 'q':
            break
        if c == '0':
            print_trials()
        elif c == 'r':
            rows = read_records()
            if not rows:
                print('  (还没有记录)')
            else:
                for r in rows:
                    print('  | ' + ' | '.join(r))
        elif c == '6':
            netenv('config')
        elif c == '7':
            netenv('restore')
        elif c == 's':
            if _HAS_SELFCHECK:
                try:
                    standalone()
                except Exception as e:
                    print('  [自检] ❌ 即时自检失败: %s' % e)
            else:
                print('  [自检] ❌ 不可用：%s' % _SELFCHECK_IMPORT_ERROR)
        elif c == 'a':
            if _HAS_SELFCHECK:
                try:
                    ap_compare_cli()
                except Exception as e:
                    print('  [自检] ❌ AP 对比失败: %s' % e)
            else:
                print('  [自检] ❌ 不可用：%s' % _SELFCHECK_IMPORT_ERROR)
        elif c.isdigit():
            run_one(int(c))
        else:
            print('  [!] 无效输入')

    print('\n  试单结束。下次继续跑时，先 [r] 看记录，别重复试已排除的。')


if __name__ == '__main__':
    main()
