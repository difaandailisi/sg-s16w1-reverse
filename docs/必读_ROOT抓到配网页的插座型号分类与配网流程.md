# 必读 · ROOT 抓到的配网页插座：型号 / 分类 / 配网流程

> 本文件回答：用户截图（ROOT 动态分析时抓到的配网页）里那个带 POWER / LINK 指示灯和圆形按钮的插座，  
> 在 App 里对应**什么型号、什么分类、走什么配网流程**。  
> 所有结论来自 ROOT 脱壳 dex 字节码反编译 + 资源文件对照，**不是猜测**。  
> 与 `配网协议_权威结论.md` 的关系：**补充细化，不推翻**。  
> 更新日期：2026-11-11

---

## 0. 结论速览

**找到了。** 截图里的插座图标就是 App 内置资源 `@drawable/wanqian`（`wanqian.png`）：  
白色圆角矩形、中间三孔插座、左下方 **POWER / LINK 双指示灯**、右下方**圆形按钮**、底部「智电生活」字样 —— 与用户现实插座完全一致。

但有一个关键新结论（此前没查到、直接影响配网成败）：

> **这张配网页是「多协议分流页」。点「配置」时先按用户选的设备类型 `eletype` 分流，  
> 只有在 `broadlink` 分支才会调用 `easyConfig`（博联 15000）。  
> 之前 ROOT 抓包抓到 15000 端口，是 hook `easyConfig` 直接触发的，  
> 只能证明「easyConfig 这个方法本身是博联」，不能证明「用户实际点配置走的就是这个分支」。**

也就是说：如果现实插座在 App 里不属于 `broadlink` 分类，用博联脚本发 15000 端口的包，协议根本不匹配 —— 这是长期配不上网的一个**尚未排除的真因**。

---

## 1. 截图页面归属（逐项对照）

| 截图元素           | 反编译证据                                                                      |
| -------------- | -------------------------------------------------------------------------- |
| 页面标题「连接wifi」   | `activity_rquipment_append.xml` 第 16 行                                     |
| 输入框「输入wifi名」   | 同上 第 20 行 `editText_wifiId`，`editable=false`（自动填当前 SSID）                   |
| 输入框「请输入wifi密码」 | 同上 第 21 行 `editText_wifiPWDId`                                             |
| 蓝色「配置」按钮       | 同上 第 22 行 `Equipment_ConfigureBtnId`，text="配置"                             |
| 两处「设备标识: 」     | 同上 第 24、40 行                                                               |
| 设备插座图标         | 同上 第 10 行 `Imgelectrical_designate_imgId`，**默认 `@drawable/wanqian`**       |
| 图标右下角蓝色小角标     | 同上 第 12 行 `electrical_designate_imgId`，`@drawable/air_conditioner_img_add` |

- 页面 Activity = **`SmartelectriclifeRquipmentAppendActivity`**（ROOT hook 时 initUI 第 331 行 ClassCastException 就是它）。
- 「设备标识」是**选择已发现设备的列表**（`showDialogshebei()` 里的 ListView，数据来自 `equEntityList`），不是手动输入框；截图下方那块空白就是还没发现设备时的空列表。

---

## 2. 具体型号

| 项                  | 值                                                                                                                                              | 证据                                       |
| ------------------ | ---------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------- |
| 铭牌型号               | **SG-S16W1**（北京国电通，16A/250V~，MAX 4000W，WiFi 2.4G b/g/n，瑞昱 RTL8710AF）                                                                           | 用户实拍铭牌 3 图（记忆日志 2026-11-10 18:55）        |
| 外观                 | 白色圆角矩形、三孔、POWER/LINK 双灯、右下圆形按钮、「智电生活」丝印                                                                                                        | `wanqian.png`（md5 与截图图标一致）               |
| App 内型号码体系         | `DeviceModel` 常量类：`DEVICE_BL10A` / `DEVICE_JINGIYI10A` / `DEVICE_JINGIYI16A` / `DEVICE_WQ16A` / `DEVICE_ZX16A` / `DEVICE_BLHW` / `DEVICE_ROOT` | 脱壳 dex 字符串池 + androguard 字段枚举            |
| 配网时上报的 deviceModel | `"101"`（`sendSeed()` 里写死）                                                                                                                      | `RquipmentAppendActivity.sendSeed()` 字节码 |

**诚实标注（没找到的部分）**：

- App 里**没有 `SG-S16W1` 这个型号字符串**（全产物搜索无命中）。App 不按铭牌型号识别设备，按「设备类型 + 云端返回的 deviceModel」识别。
- 因此**无法从静态代码确定 SG-S16W1 对应 `WQ16A` / `ZX16A` / `JINGIYI16A` 中的哪一个**。这一步必须运行时确认（frida hook `eletype` / `eleIconCode` / 服务器返回的设备类型），或由用户回忆当时在 App 里选的是哪个分类。

---

## 3. 具体分类（两级，别混）

### 3.1 主配网页 `RquipmentAppendActivity` 的 `eletype`（initUI 构造 adapterList）

| eletype                                                                 | 图标资源                    | 点「配置」后调用                                                              | 协议                         | 超时    |
| ----------------------------------------------------------------------- | ----------------------- | --------------------------------------------------------------------- | -------------------------- | ----- |
| `broadlink`                                                             | `addele_broadlink_xiao` | `bolian_peizhi()` → 线程$15 → `easyConfig()` → `deviceEasyConfig(json)` | **博联 EasyConfig，端口 15000** | 75 s  |
| `jingyi`                                                                | `addele_jingyi`         | `jingyi_peizhi()` → 线程$11                                             | 精易 EasySdk                 | 120 s |
| `zhixin`                                                                | `newzhixin`             | `zhixian()` → 线程$23                                                   | 智芯                         | 75 s  |
| `wanqian`                                                               | `wanqian`（即截图图标）        | `wanqian_peizhi()` → `ABSimpleConfig.startConfig(ssid,pwd)`           | **瑞昱 SimpleConfig / ABox** | 120 s |
| `kongtiao` / `433` / `broadlink_RM2` / `broadlink_RM2ToEle` / `jhlight` | —                       | 其他分支                                                                  | 红外/空调等                     | —     |
| （startBound）                                                            | —                       | `startEsptouch()` + `startUdpReceiver()`                              | 乐鑫 EspTouch                | —     |

> `onClick` 字节码：`eletype.hashCode()` → sparse-switch → 各 `equals` → 调用对应 `*_peizhi()`。  
> 证据文件 `config_page_methods.txt`（第 327-435 行）、`config_branch_methods.txt`。

### 3.2 关联/京东页 `RquipmentAppendJDActivity` 的中文分类（用户之前搜的「16A插座 / 智能插座」）

`initUI` 构造 6 个 `EleEnty`，`eletype` 直接用中文分类名：

| 中文分类（eleIconCode） | 图标资源                    | 说明书图（showDialog 切换）                           | 点「配置」后调用                            |
| ----------------- | ----------------------- | --------------------------------------------- | ----------------------------------- |
| 智能插座10A           | `addele_broadlink_xiao` | `descriptionsocket10a`                        | `bolian_peizhi()`（博联）               |
| **智能插座16A**       | `newzhixin`             | **`descriptionsocket16a`**（长按 Reset 3 秒，蓝灯快闪） | **`zhixian()`（智芯）**                 |
| 智能红外插座10A         | `addele_jingyi`         | `descriptionsocket10a16a`                     | `jingyi_peizhi()`（精易）               |
| 智能红外插座16A         | `addele_jingyi16`       | `descriptionsocket10a16a`                     | 精易系（addJYDevice）                    |
| 智能红外插座            | **`wanqian`**           | **`newsocket`**（新版插座：长按开关 5 秒快闪、点「下一步」）       | 万千/瑞昱系                              |
| 红外设备              | 红外图标                    | `description_hw`                              | `HWBldevicePair()` / `BLInfrared()` |

> 说明书图片与资源的 md5 完全一致（已核对）：
>
> - `说明书图片/1_16A插座_长按Reset键3秒_蓝灯快闪.png` = `descriptionsocket16a.png`
> - `说明书图片/2_10A-16A插座_通电等60秒_红灯双闪.png` = `descriptionsocket10a16a.png`
> - `说明书图片/3_10A插座_长按开关_蓝灯快闪.png` = `descriptionsocket10a.png`
> - `说明书图片/4_新版插座_长按开关5秒_快闪.png` = `newsocket.png`
>
> `dialog_activity_attention_matter2.xml` 默认图是 `descriptionsocket10a16a`（10A-16A 通电等 60 秒红灯双闪），运行时按分类 `setImageResource()` 切换。

**注意「智能插座16A」走的是 `zhixian()`（智芯），不是博联。** 这与 `配网协议_权威结论.md` 里「配网=博联」并不矛盾 —— 权威文档描述的是 `easyConfig` 这个方法（broadlink 分支），而「智能插座16A」是另一条分支。

---

## 4. 完整配网流程逻辑（字节码还原）

```
进入配网页 (RquipmentAppendActivity)
  ├─ onResume → initView()：读当前连接 SSID，自动填入「输入wifi名」(editable=false)
  ├─ initUI()：构造 3 个设备类型选项 (broadlink/jingyi/zhixin)，绑定点击
  ├─ 点插座图标 → showDialogImg()：弹 ListView 选设备类型 → 设置 eletype
  ├─ 点「注意事项」→ showDialog()：显示该分类的说明书图
  └─ 用户手动输入 WiFi 密码
        ↓
  点「配置」(onClick)
  ├─ 校验：eleIconCode 非空 / wifi名非空且不含中文 / 密码非空
  ├─ 按 eletype.hashCode() sparse-switch 分流：
  │    broadlink → bolian_peizhi() → 新线程 → easyConfig(ssid,pwd,75,dialog)
  │                  └─ 构造 JSON {ssid, password(trim后非空才加), timeout:75, gatewayaddr:网关IP}
  │                  └─ mBlNetwork.deviceEasyConfig(json) → libNetworkAPI.so
  │                      → native 发 UDP 15000（同步包 5/25 + 3bit 长度编码）
  │    jingyi    → jingyi_peizhi() → EasySdk（120s 倒计时）
  │    zhixin    → zhixian()（75s）
  │    wanqian   → wanqian_peizhi() → ABSimpleConfig.startConfig(ssid,pwd)（瑞昱 SimpleConfig）
  │    其他      → 红外/空调/乐鑫 EspTouch + UdpReceiver 分支
  └─ 等待设备回包
        ↓
  probeList() / devicePair() → 轮询发现设备
        ↓
  「设备标识」列表显示已发现设备 → 选中 → addBLDevice / addJYDevice / addZXDevice
        ↓
  RequirementHttp(mac) / sendSeed() → 云端绑定（服务器 zdsh.sgcall.cn 已死，绑定必失败，
                                      但局域网配网+控制不依赖云）
```

`easyConfig` 返回值解析：`CODE`（int）+ `MSG`（String）；`CODE=0` 且 `MSG="success"` → UI 成功回调；否则 Toast「意外」。

---

## 5. 对「一直配不上网」的解释（重要）

1. **之前 pcap 抓包是 hook `easyConfig` RPC 直接调用的** —— 绕过了 `onClick` 的 `eletype` 分流，等于**默认假设了 broadlink 分支**。
2. 脚本 `博联easyconfig配网_实测修正版.py` 复刻的是 `easyConfig` 的发包，编码经 pcap 逐字节验证正确，但它**只在设备属于 broadlink 分支时有效**。
3. 用户现实插座外观是 `wanqian.png`，而「智能红外插座」分类的图标就是它，且该图标是主配网页的**默认图标**；`wanqian` 分支走的是 `ABSimpleConfig`（瑞昱 SimpleConfig，端口 18864 / PIN 57289961 / AES-KW），**与博联 15000 完全不兼容**。
4. 若用户在 App 里实际走的是 `zhixin` / `jingyi` / `wanqian` 分支，用博联脚本发 15000 端口，插座根本不会解析 —— 这可以解释「蓝灯快闪但配不上，过一会儿超时退出」。

> 这是**尚未排除**的真因，不是已定论。需要下一步运行时确认（见第 7 节）。  
> 同时 `配网协议_权威结论.md` 第 4 节列的环境因素（多网卡、广播帧、AP 隔离）依旧有效，两者可叠加。

---

## 6. 已确定 vs 未确定

**已 100% 确定（字节码 / 资源 / md5 三重证据）**

- ✅ 截图页面 = `activity_rquipment_append.xml` + `SmartelectriclifeRquipmentAppendActivity`
- ✅ 截图插座图标 = `@drawable/wanqian` = 用户现实插座外观（POWER/LINK + 圆形按钮 + 智电生活）
- ✅ 配网页按 `eletype` 多协议分流，各分支对应的方法与协议
- ✅ `easyConfig` = 博联 `deviceEasyConfig`（15000，75s，网关 IP）—— 权威文档结论在此分支内成立
- ✅ 中文分类 6 项、说明书图 4 张的对应关系
- ✅ `wanqian_peizhi()` = `ABSimpleConfig.startConfig()`（瑞昱 SimpleConfig 系）
- ✅ 「智能插座16A」→ `zhixian()`（智芯），「智能插座10A」→ `bolian_peizhi()`（博联）

**未确定（必须运行时确认，不能靠猜）**

- ❓ **SG-S16W1 铭牌型号对应哪个 App 分类 / eletype** —— App 内无型号字符串，静态代码无法确定
- ❓ 用户当时在 App 里实际选的是哪个类型（这决定真实配网协议）
- ❓ `DeviceModel` 常量（WQ16A / ZX16A / JINGIYI16A）与中文分类的映射表

**本轮补上、已从残留项移除（2026-11-12）：**

- ✅ `zhixian()` / `jingyi_peizhi()` 两条分支底层 Runnable 已反编译完成：
  `zhixin → zhiXinConfig() → 精易 EasySdk`、`jingyi → jingYiBound() → 乐鑫 EspTouch`。
  证据 `inner_branch_dump.txt` / `main_activity_dump.txt` / `easysdk_dump.txt`；
  汇总见 `必读_配网章程_全分支协议与逐项试单.md` 第 1 节。
- ✅ 5 条分支全部保留在逐项试单矩阵，`zhixian` 编号 ② **未排除**。

---

## 7. 下一步（2026-11-12 修订：改为逐项试单，不再只靠运行时抓 eletype）

静态层面已到头：铭牌型号与 `eletype` 的映射在 App 代码里不存在，模拟器脱壳环境里配网页控件又全为
`null`（`peiwang_runtime_dump.txt`）。因此**不再指望靠一次运行时抓取定协议**，改为按
`必读_配网章程_全分支协议与逐项试单.md` 把 5 条分支各发一次包、看蓝灯/上线逐项排除：

1. 运行 `broadlink_control/配网逐项试单.py`，按编号 ①~⑤ 逐项试，结果记入 `broadlink_control/试单记录.csv`。
2. 试前先排除物理层干扰：拔网线、只用 2.4G WPA2、关 AP 隔离，避免多网卡把广播发错网卡。
3. **不能按「按圆形开关」排除 `zhixian`**（编号 ②）：圆形按钮可能兼作 Reset，现实里这条一次没试过。
4. 5 条分支底层 Runnable 已于 2026-11-12 全部反编译完成；脚本现状：博联
   `博联easyconfig配网_实测修正版.py`、瑞昱 `瑞昱simpleconfig配网.py`、智芯 `智芯EasySdk配网.py` 已写；
   `jingyi` / `startBound`（乐鑫 EspTouch）PC 脚本待补。
5. 需要用户确认：铭牌 SG-S16W1、当时在 App 里选的分类名、长按的是 Reset 孔还是圆形开关、灯是蓝还是红快闪。
6. 命中某条分支后再回该分支协议文档微调参数；5 条全失败再查物理层（广播帧 / AP 隔离 / WPA3 / 2.4G）。

---

## 8. 证据文件索引

| 文件                                                     | 内容                                                                                  |
| ------------------------------------------------------ | ----------------------------------------------------------------------------------- |
| `用户截图_配网页.jpg`                                         | 用户提供的 ROOT 抓包时配网页截图（复制自会话）                                                          |
| `apktool_out/res/layout/activity_rquipment_append.xml` | 配网页布局（默认图标 wanqian）                                                                 |
| `apktool_out/res/drawable-hdpi-v4/wanqian.png`         | 插座产品图（POWER/LINK + 圆形按钮）                                                            |
| `说明书图片/*.png`                                          | 4 张官方配网说明图（与资源 md5 一致）                                                              |
| `config_page_methods.txt`                              | `onClick` / `initUI` / `showDialog*` 完整字节码                                          |
| `config_branch_methods.txt`                            | `easyConfig` / `bolian_peizhi` / `jingyi_peizhi` / `zhixian` / `wanqian_peizhi` 字节码 |
| `jd_activity_methods.txt`                              | JD 页 `initUI` / `onClick` / `showDialog` 完整字节码                                      |
| `配网协议_权威结论.md`                                         | 博联分支协议参数（唯一真源）                                                                      |
| `必读_已ROOT动态分析与反编译协议列表.md`                              | 全协议总表                                                                               |
