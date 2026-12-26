# 必读 · ABox 9527 本地通道：IDA 实证密钥 / 帧结构 / on-off 命令字定性

> 建立时间：2026-11-12 09:3x
> 触发：用户拍板「只读分析，不动设备、不碰 220V」——用 IDA 9.5 反编译 `libABIoTSDK.so`，
> 提取 `ASE128_KEY` 明文、`on/off` 的 cmd0/cmd1、帧结构；组一个合法 ABox 包做探测骨架。
> **本轮边界（严格遵守）**：纯本地静态分析 + 离线解密计算，**零发包、零设备接触、零 220V、未下发任何开关指令**。
> 后续「发探测帧 → 空载 → 真实 on/off」三步各自需用户重新拍板，本档不代替授权。

---

## 0. 一句话结论

1. **密钥实证成功**：`ASE128_KEY = b"AmazingBOXMEMBER"`、`ASE128_IV = 00080001010800010307090a050c0503`。
   用它们解密 T2 抓到的 132B 真实帧，明文命中 5 个已知 TLV 特征；反向用同一组 KEY/IV 重新加密
   **逐字节 100% 复现真实帧**。此前「4B 明文 magic + 128B AES-CBC 密文」的推测由「未证实」升为「已实证」。
2. **帧结构逐字段还原**（见 §3），可构造任意（白名单内）合法 ABox 帧。
3. **on/off 的 cmd0/cmd1 在本设备上不存在**——不是没找到，是压根没有：本机 App 开关走云端 1112，
   `ABSocketRequest` 唯一调用点是 `setRoute`（cmd0=1/cmd1=2，只指派云端地址）。见 §4，这是本轮最重要的**否定结论**。

---

## 1. IDA 9.5 提取过程与踩坑（复现用）

- 库：`apk_reverse/libs/libABIoTSDK.so`，ARM ELF32，29908B，已 strip（无 `.symtab`）。
- IDA 路径在 **D:** 不是 C:：`/d/Program Files/IDA Professional 9.5/idat.exe`。
- 头less 命令：
  ```
  idat.exe -A -S".../ida_abox_keys.py" -L".../ida_abox_keys.log" ".../libs/libABIoTSDK.so"
  ```
- 三次 API 踩坑，已修（脚本见 §7）：
  1. `ida_bytes.get_first_strlit()` 在 9.5 不存在 → 改为按段扫描字符串 + `idautils.Names()`。
  2. `idc.STRLIT_DEFAULT` 移到 `ida_nalt` → 改为 `ida_bytes.get_bytes()` 原始读取。
  3. `ida_name.get_name_ea_simple()` 在 9.5 不存在 → 改用 `idautils.Names()` 枚举 + `ida_name.get_name_ea(BADADDR, nm)` 兜底。
- `.i64` 数据库已缓存，重跑 IDA 会「Load existing」，很快；无需重新 autoanalysis。

**静态提取结果（`abox_keys_report.txt`）**：

| 符号 | 地址 | 16B 内容 | 说明 |
|---|---|---|---|
| `ASE128_IV` | `0x627b` | `00080001010800010307090a050c0503` | IV（二进制） |
| `ASE128_KEY` | `0x628b` | `416d617a696e67424f584d454d424552` = `AmazingBOXMEMBER` | KEY（ASCII） |
| `ASE128_IV_ptr` | `0x7f30` | 值 `0x627b` | 字面量池指针 → 指向 IV |
| `ASE128_KEY_ptr` | `0x7f34` | 值 `0x628b` | 字面量池指针 → 指向 KEY |

两条独立指针链交叉验证：`IV_ptr@0x7f30 → 0x627b`、`KEY_ptr@0x7f34 → 0x628b`，与
`encodeHeaderAndDatas@0x2954` / `decodeData@0x2a08` 反汇编里 `LDR ... ASE128_IV_ptr / ASE128_KEY_ptr` 完全一致。
⚠️ `.dynstr` 里的字符串 `"ASE128_KEY"`/`"ASE128_IV"` **只是名字字面量**，不是密钥本身；真实 16B 在 `.rodata`。

---

## 2. 加密规则（`encodeHeaderAndDatas@0x2954` 反汇编还原）

```
输入 = 已组好的明文帧（58B 头 + 7B 子帧头 + dataLen B TLV + 8B 尾）
 1. 保留输入前 4 字节（magic 11 1d 1e 1f）明文，不加密
 2. 其余 (len-4) 拷入新缓冲，零填充到 16 的倍数
 3. AES128_CBC_encrypt_buffer(out, in, len, KEY=AmazingBOXMEMBER, IV=0008...0503)
 4. 最终帧 = 4B magic + 密文
```
实测 132B = 4 + 128（16 倍数）✓。CBC 为标准链式（`AES128_CBC_encrypt_buffer@0x2680` 每块用上一块密文更新 IV）。
另有 `AES128_ECB_encrypt/decrypt`，但本协议走 CBC。

**离线解密实证（`解密验证_ABox帧.py` → `abox_decrypt_report.txt`）**：
主组合解密 128B 密文后，明文命中 5 个已知特征：
`MAC 6B(a433d1014846)@+10`、`serverIp 4B(c0a803ec)@+64`、`"<PLUG_MAC_1>"@+76`、
`"USER"@+96`、`"<HOST_IP>"@+103`；且 `plain[0]=0x01`（abPackHeader 写的 version=1）。
ECB 对照与 KEY/IV 互换均 0 命中 → 排除误判。

---

## 3. 帧结构（完整还原，帧偏移 = 明文偏移 + 4）

| 帧偏移 | 字节 | 字段 | 来源/备注 |
|---|---|---|---|
| 0–3 | `11 1d 1e 1f` | magic | `abPackHeader@0x27c4` 写死，**明文** |
| 4 | `01` | version/flag | abPackHeader `[4]=1` |
| 5–12 | `dfcdf46a00000000` | time() 8B | abPackHeader 循环写 8 字节（实测只有低 4B 有效）|
| 13 | `00` | deviceType 低位 | abPackHeader `[0xD]=R7` |
| 14–19 | `a4 33 d1 01 48 46` | MAC 6B | 与设备 MAC 一致 |
| 20–29 | `00`×10 | 保留/零 | |
| 30–43 | `2e3e4e5e6e7e e7e6e5e4e3e2e1e0` + `00` | SDK 常量区 | 即 `.rodata` 里 `AmazingBOXMEMBER` 后紧跟的 13B，被打包进帧头 |
| 44–57 | `00`×14 | 保留/零 | |
| 58 | `FE` | 子帧 magic | `abPackRawData@0x28a4` 写 `[0]=0xFE` |
| 59–60 | `00 37` | dataLen=55（大端）| 子帧 `[1..2]` |
| 61 | `01` | **cmd0** | 子帧 `[3]`，setRoute 实测值 |
| 62 | `02` | **cmd1** | 子帧 `[4]`，setRoute 实测值 |
| 63 | `00` | 保留 | 子帧 `[5]=0` |
| 64 | `02` | 固定 | 子帧 `[6]=2` |
| 65–119 | 55B | TLV data | `00 04 05 c0a803ec 01 02 03 1c19 0212 0c "<PLUG_MAC_1>" 03 05 0c "USER" 04 0e 0c "<HOST_IP>"` |
| 120–127 | `00`×8 + `51 c9 00 00` | 尾部 8B + 未知校验/长度 4B | `encodedDataWithParams` 末尾 memcpy 8B；`51c9` 含义**未确认** |

> 与 `ABSocketPacket.parsePacket` 的固定偏移（`deviceType@9`、`srcPort@44-45`、`retCode@53`、
> `dataLen@55-56`、`data@61`）**不一致** —— 那是「响应/解析侧」布局，本表是「发送侧」加密前布局，别混用。

⚠️ 尾部 `51 c9 00 00` 含义未定：改 TLV/cmd 后若不更新它，设备是否接受**未经验证**。
故骨架默认只做**原样重放**，不改字段。

---

## 4. on/off 命令字：**不存在**（硬性否定结论）

| 证据 | 内容 |
|---|---|
| 控制链 | `HttpQuestControl()` → `HttpUtil.netRequest(..., 1112, ...)` → `POST zdsh.sgcall.cn:7193/slms_2.0`；JSON `inst="1"`→OFF、`"0"`→ON |
| `ABSocketRequest` 调用点 | 全 dex 只有 `ABSimpleConfig.startRouteID()` 一处：`new ABSocketRequest("setRoute", 256, cmd0=1, cmd1=2, macBytes, devType, prodId, devIp, 9527, 10, false)` |
| native 侧 | `sendSocketCommand` 的 cmd0/cmd1 由 Java 传入，.so 内无 on/off 常量表 |
| 结论 | **libABIoTSDK.so 里没有 on/off 的 cmd0/cmd1，Java/native 层均无**。9527 通道在这台设备上只用于配网后指派云端地址（setRoute），不是开关通道。 |

→ 用户原计划的最后一步「发真实 on/off 碰继电器」**在 9527 本地通道上无命令字可用**。
可选替代（均未执行、需重新拍板）：
- 走 **C 方案 / 1112 假云**：设备连本机 7788 交 `configinfonew` 后，由本机伪装云端下发控制（当前最高优先级路线）。
- 通过 **SWD 物理 dump RTL8710AF 固件**（F 区拆机档有调试口）找固件侧的本地开关指令字——涉及 220V，须另行授权。

---

## 5. 本轮产物与自验证

| 文件 | 作用 |
|---|---|
| `apk_reverse/ida_abox_keys.py` | IDA 9.5 头less 脚本：枚举名字 → 读 `ASE128_KEY/IV` 16B（含 `_ptr` 交叉验证）|
| `apk_reverse/abox_keys_report.txt` | IDA 提取报告（本轮成功版）|
| `apk_reverse/abox_ida_report.txt` | 28KB 反汇编报告：11 个候选函数 + 字符串 + `AmazingBOXMEMBER` 周边字节 |
| `apk_reverse/解密验证_ABox帧.py` | 离线解密 + 多 KEY/IV 候选打分 + 明文帧结构输出（纯计算）|
| `apk_reverse/abox_decrypt_report.txt` | 解密实证报告：5 特征命中、明文 hex 分行 |
| `broadlink_control/ABox_9527探测骨架.py` | **组包/探测骨架**：填入实证 KEY/IV、实现 `build_abox_frame`、`--verify`/`--listen`/`--probe`/`--decrypt` |

**`--mode verify` 实测结果（零发包）**：
```
重建帧长 132 = 真实帧长 132
逐字节一致 : ✅ 是 —— 组包/加密逻辑 100% 复现真实帧
重建帧再解密 == 明文模板 : True
```
即 KEY/IV/帧结构闭环实证，`build_abox_frame()` 可构造任意（白名单内）合法帧。

**骨架安全护栏（硬约束）**：
1. `build_abox_frame` 的 cmd0/cmd1 白名单**仅** `(1,2)=setRoute`；其余一律抛 `ValueError`。
2. 默认 `--mode listen`：**零发包**被动监听 9527（组播 239.5.2.7 + 单播），抓到 `111d1e1f` 帧会自动解密打印。
3. `--mode probe` 即使显式 `--allow-send`，也**只重放已验证的 setRoute 帧**（不含 on/off），且需交互输入 `YES` 二次确认；不带 `--allow-send` 直接拒绝执行。
4. `--mode decrypt` / `--mode verify` 纯本地计算，不碰网络。

---

## 6. 未定论 / 下一步（需用户拍板）

1. **未发任何包到设备**：本轮只有离线解密与 `--verify` 自比对。设备 9527 是否响应仍未知。
   文档 `必读_配网成功后_本地控制协议与权限清单.md` §2.2 实测「48 端口全关、零广播」，
   `必读_T6_本地控制通道与configinfonew门禁.md` 更进一步：**9527 在 configinfonew 成功前不开**。
2. 三步待授权（各自独立拍板，不连做）：
   - ① **发探测帧**（空转验证）：重放 setRoute 帧到 `<PLUG_IP_1>:9527`，看是否有回包 / 端口是否开。
   - ② **空载一次**：确认能对话后发一次无害帧（非开关）。
   - ③ **真实 on/off**：⚠️ 当前 9527 无命令字，需先走 §4 的替代路线拿到指令字，**否则此步不可执行**。
3. 想让 9527 真正打开，前置是 **C 方案**：DNS 把 `smartplug.sgcall.cn` 抢答到 `<HOST_IP>`，
   本机起 7788 假服务器正确回 `configinfonew`（设备每 6s 重连一次）。
4. 尾部校验字段 `51 c9` 未解：若要改 TLV/字段，需 hook 或更多帧样本。

---

## 7. 复现命令（备忘）

```bash
# IDA 提取 KEY/IV
cd apk_reverse
"/d/Program Files/IDA Professional 9.5/idat.exe" -A -S"ida_abox_keys.py" -L"ida_abox_keys.log" "libs/libABIoTSDK.so"
# 离线解密实证
python3 解密验证_ABox帧.py
# 组包自验证（零发包）
cd ../broadlink_control && python3 ABox_9527探测骨架.py --mode verify
# 被动监听（零发包，默认）
python3 ABox_9527探测骨架.py --mode listen --minutes 5
# 解密任意抓到的帧
python3 ABox_9527探测骨架.py --mode decrypt --hex 111d1e1f...
```

> 依赖：`cryptography`（本机已装）；`Crypto` / `Cryptodome` 也在，但 `Crypto` 顶层导入 MISSING，
> 脚本统一用 `cryptography.hazmat.primitives.ciphers`。
