# 必读 · T2：`10038.pat` 字段块完整解密（含 on/off 结论修正）

> 时间：2026-11-12（本轮续做） | 触发：用户「还记得我们是插座吧。现在应该还能连上。先做TT2和T3」
> 章程定位：T2（★★★☆☆）——「⑥a：`.pat` 的 `sp_control_req_t` 字段块」，此前**唯一没做完的纯静态实证活**，且旧记录「FIXED_KEY + 文件头 16B 试解 112B 字段块均乱码」。
> 脚本：`pat_decode_T2.py`（落盘、可复跑）；原始输出：`pat_T2_out.txt`。
>
> ⚠️ 边界：纯静态解资源文件，**不碰设备、不抓包、不下发 on/off**。

---

## 1. 结论先行

1. **`.pat` 字段块已 100% 解密成功**，27 个结构、全部字段块、全部字段名/字节偏移/大小都拿到，且自洽。
2. **解密链与 `.bl` 完全同构**：文件头 `[16:32]` 用 `FIXED_KEY` 解出 16B **载荷 key**，再用它 + 固定 IV 解每个 112B 字段块。`10038.pat` 的载荷 key = `d31b7bd48c6a54a05116b9b790cfb61c`。
3. **🔴 任务前提被修正**：`sp_control_req_t` 的二进制 schema **只有 1 个字段 `cmd`（int32，偏移 0，结构总长 4B）**。
   **没有 `relaySwitch`、没有 `status`、没有 `mask`、没有任何 on/off 字段。**
   → 「从 `.pat` 里定位 `relaySwitch` 的字节偏移」这个目标**不成立**，不是没解出来，是它不在这层。
4. `step2_result.md` §5 的两条遗留之一（「解析 `.pat` schema 块拿精确偏移」）**以「该字段不存在」的方式确定性闭合**。
5. `relaySwitch` 来自 `assets/js/cj3.js` 的**应用层 JS 对象模型**；SP1/SP2 命令族来自 `libBLNetwork.so` 的字符串；本机实机 9527 帧走 ABox（`step3_result.md`）。**三套东西，互不为证**。

---

## 2. 解密链复刻（`sub_24990` 逐行对照，修正旧判断）

反编译原文：`bl_decrypt_ida_report.txt` 第 64–170 行。

```c
v32 = unk_359CC;                                  // FIXED_KEY = 3a211807bc5a93e2d42d8037e48a987a
v9 = v7 + 4;                                      // = file[16:]
networkapi_luen(v7 + 4, n - 16, v31);            // v31 = MD5(file[16:]) = 文件头 16B（校验）
memcmp(v31, v7, 0x10)                             // 校验头部
bl_data_tfb_decrypt(v9, 16, &v32);                // 用 FIXED_KEY 解 file[16:32]，原地写回
v5 = (FILE *)v31;
v5->_flags        = *v9;                          // ┐
v5->_IO_read_ptr  = v10;   // = v9[1]            // │ 4 次写，把「解密后的 header」
v5->_IO_read_end  = v11;   // = v9[2]            // │ 拷进 v31 栈区
v5->_IO_read_base = v9[3];                       // ┘
*(_OWORD *)a4 = *((_OWORD *)v7 + 2);             // a4 = file[32:48]
memcpy(a2, v7 + 12, ...);                        // a2 = file[48:]（结构数组）
for (na = 0; na < a2[1]; ++na)                   // a2[1] = file[52:56] = 27 = 结构数
  for (i = 0; i < v14[15]; ++i)                  // v14[15] = 结构+60 处的字段块数
    bl_data_tfb_decrypt(&a2[908*na + 16 + 28*i], 112, v31);   // key = v31
```

> 🔴 **修正上一轮的中间判断**：上一轮说「`v31` 是 MD5 hash、作字段块 key 是 IDA 伪代码误导」——**不准确**。
> `v31` 确实先被 `networkapi_luen` 写成 MD5，但紧接着被 `v5->_flags = *v9` 等 4 次赋值**覆盖成解密后的 header**。
> IDA 把 `v5` 标成 `FILE*` 造成误导，但**伪代码的语义是对的**：传进字段块解密的 `v31` 最终值 = 解密后 header。
> 这与 `.bl` 链 `sub_23DB8` 里 `v13` 先 MD5、再被 4 个 DWORD 覆盖成 header、最后当载荷 key **完全同构**。所以「`.pat` 和 `.bl` 用同一条密钥链」成立，上一轮实证的 `d31b…` 就是 `v31`。

### 实证（`10038.pat`，size 290656，md5 `aef1a8398da98a3072ba5cba342a2f44`）

```
head16                 = 30f9d295f82cffd441b6e7dd0413ebed
MD5(file[16:])         = 30f9d295f82cffd441b6e7dd0413ebed   → match_head16=True
file[16:32]            = f0be052ce3ffb5b55205c06edfe8e2f0
D_FIXEDKEY([16:32])     = d31b7bd48c6a54a05116b9b790cfb61c  ← 字段块 KEY
file[32:48]            = 01000000000000000000000000000000
file[52:56]  a2[1]     = 27                                 ← 结构总数
```

`bl_data_tfb_decrypt @0x846C`（`networkapi_config_ida_report.txt`）确认：IV 由 `dword_35408` 重排得到 `562e17996d093d28ddb3ba695a2e6f58`，`networkapi_tfb_crypt_cbc(..., a1, a1)` **原地解密**。每个 112B 字段块**独立 CBC**、都从同一 IV 起。

> 第一块明文 = `34 00 00 00 01 00 00 00 …`，其 raw 块解密值 `D(C1) = 622e17996d093d28ddb3ba695a2e6f58` 与 IV `562e…` 仅首字节差 `0x62^0x56=0x34` —— 这正好反证 IV 与 key 都取对了。

---

## 3. `.pat` 文件布局（实证）

```
file[0:16]    16B   MD5 校验 hash（= MD5(file[16:])）
file[16:32]   16B   加密 header；用 FIXED_KEY 解出 → 载荷 key
file[32:48]   16B   清单元数据（10038 = 01000000 + 全 0）
file[48:...]        结构数组，步长 3632B = 908 DWORD，共 27 个
```

单结构（base = `48 + 3632*na`）：

| 偏移 | 长度 | 内容 |
| --- | --- | --- |
| `base+0` | 16B | 保留 / na=0 处为模板根信息（`16 / 27 / "10024"`） |
| `base+16` | 32B | **明文结构名** ASCIIZ（`sp_control_req_t` 等） |
| `base+48` | 16B | 元数据 4×DWORD：`<24, 结构ID, 结构字节大小, 字段块数>` |
| `base+64` | n×112B | **加密字段块**，第 i 块在 `base+64+112*i` |

例：`sp_control_req_t` = na=14，base=`0xC6D0`，名字 `0xC6E0`，元数据 `0xC700` = `(24, 1029, 4, 1)`，唯一字段块 `0xC710`。

### 字段块（112B = 28 DWORD）解密后的记录布局

| 偏移 | 含义 | 例（`sp_control_req_t`） |
| --- | --- | --- |
| `+0` | 魔数 `0x34` = 52 | `34 00 00 00` |
| `+4` | 字段序号（1-based） | `01 00 00 00` |
| `+8` | **字段在结构中的字节偏移** | `00 00 00 00` |
| `+16` | 类型码（7=int32 / 5=int16 / 0x20b=子结构 / 0x201=数组…） | `07 00 00 00` |
| `+28` | 字段大小（B） | `04 00 00 00` |
| `+32` | 字段大小 / 元素数（重复） | `04 00 00 00` |
| `+44` | **字段名 ASCIIZ**（最长 68B） | `cmd\0` |

自洽校验：`sp_control_res_t` 字段 `cmd`@0(4B) + `timeconf`@4(480B) = 484B = 元数据 `m2`；`sp_refresh_req_t` 末字段 `time`@496(8B) → 504B = `m2`。**全部 27 个结构偏移/大小与元数据吻合**。

---

## 4. 全 27 结构字段表（本轮新增实证）

| na | 结构 | 大小(B) | 字段块 | 字段名（按顺序） |
| --- | --- | --- | --- | --- |
| 0 | `<root:10024>` | 8 | 7 | `year second minute hour weekday day month` |
| 1 | `sp_time_info_t` | 12 | 11 | `enable week start done on_hour on_min off_hour off_min on_sec off_sec mask` |
| 2 | `sp_period_t` | 196 | 2 | `count period` |
| 3 | `sp_period_cfg_t` | 64 | 2 | `name lock` |
| 4 | `sp_info_t` | 24 | 6 | `on on_enable mask off off_enable reserve` |
| 5 | `sp_timer_t` | 196 | 2 | `count timer` |
| 6 | `sp_timer_cfg_t` | 2 | 2 | `hour minute` |
| 7 | `sp_rand_time_t` | 8 | 5 | `starttime endtime weeks enable mask` |
| 8 | `sp_rand_task_t` | 4 | 4 | `hour minute second reserve` |
| 9 | `sp_cycle_time_t` | 16 | 7 | `starttime endtime onsec offsec weeks enable mask` |
| 10 | `sp_cycle_task_t` | 480 | 5 | `period_cfg info timer_cfg rand cycle` |
| 11 | `sp_timeconf_t` | 4 | 1 | `cmd` |
| 12 | `sp_refresh_req_t` | 504 | 7 | `cmd status mask timeconf ele_protect protect_time time` |
| 13 | `sp_refresh_res_t` | 8 | 3 | `cmd status mask` |
| **14** | **`sp_control_req_t`** | **4** | **1** | **`cmd`** |
| 15 | `sp_control_res_t` | 484 | 2 | `cmd timeconf` |
| 16 | `sp_config_req_t` | 4 | 1 | `cmd` |
| 17 | `sp_config_res_t` | 10 | 2 | `len data` |
| 18–26 | `sp_energy/voltage/elecurrent/elehertz/activepower_req_t`、`*_res_t`（缺 `sp_activepower_res_t`） | 10 | 2 | `len data` |

> 注：`step2_result.md` 旧写「13 个 `sp_*` 结构 / 明文协议 schema」—— 实际是 **27 个结构块（含模板根）**，且字段块**加密**。见 §6 勘误。

---

## 5. 关键结论：on/off 不在这一层

- `sp_control_req_t` = **4 字节 `cmd`**，`10038_解密Lua全文.lua` 的 `controlpickle()` 也只写 `cmd=2` 和 `mask=0xfffe`，**不写 on/off**。
- `mask` 是框架级「字段存在位图」，**不是** `sp_control_req_t` 的字段（该结构里根本没有 `mask` 字段名）。
- `relaySwitch`（`0`=关 / `2`=开）来自 `assets/js/cj3.js`、`cj1.js`、`cj31.js` 的**应用层 JS 设备对象模型**（`step2_result.md` §4），走的是 App 云端 1112 链路，**不是** `.pat` schema 字段。
- `sp_info_t` 里的 `on` / `off` 是**定时任务**的开关时间点（`sp_time_info_t` 的 `on_hour/on_min/off_hour/off_min` 同族），**不是即时开关命令**。
- 本机实机 9527 帧是 ABox `setRoute`（`step3_result.md`），**不含 on/off**；`ABox_9527探测骨架.py` 头部已实证「on/off 命令字在本 SDK/设备上不存在；开关走云端 1112」。

→ **T2 的静态目标（找 on/off 精确字节偏移）已确定性闭合：`.pat` 里没有这个字段，找不到，也不需要再找。**
→ 想拿 on/off 的真实下发字节，只能走 **T0 现场**（插电 + 短按开/关 + 全景监听切片），抓 App 云端 1112 或设备侧包；这是运行时问题，不是继续挖库能解。

---

## 6. 三份 `.pat` 对照（链的通用性验证）

| 模板 | size | md5 | 载荷 KEY | 结构数 | 结构族 | 有无 `sp_control_req_t` |
| --- | --- | --- | --- | --- | --- | --- |
| `10038.pat` | 290656 | `aef1a839…` | `d31b7bd48c6a54a05116b9b790cfb61c` | **27** | `sp_*`（SPMini 插座） | ✅ 有，仅 `cmd` |
| `10002.pat` | 290656 | `3cc1d6f1…` | `aadf5f9c874476899cad1e11735e2c43` | 25 | `rm_*`（红外遥控） | ❌ 无 |
| `10108.pat` | 290656 | `373590fb…` | `a8d320f917ba67120f95f3e3dcceab51` | 25 | `rm_*` | ❌ 无 |

三份文件 `MD5([16:]) == head16` 全部成立、`FIXED_KEY` 通用、载荷 key 各不相同 → **每个模板有独立文件级 key，但都从 `[16:32]` 用同一把 `FIXED_KEY` 解出**。链的通用性验证通过。
`10002`/`10108` 是 `rm_*`（`rm_refresh_req_t` / `rm_info_t` / `rm_task_baseinfo_t`…），**不是插座**，与 SG-S16W1 无关。

---

## 7. 闭合的遗留 / 未闭合的部分

| 项 | 状态 |
| --- | --- |
| `step2_result.md` §5「解析 `.pat` schema 块拿精确偏移」 | ✅ 闭合 —— 字段表已全量拿到；`sp_control_req_t` 无 `relaySwitch`，偏移不存在 |
| `step2_result.md` §2「`.bl` 密钥未破」 | ✅ 早已被后续 `解密_bl_提取Lua.py` 破掉（本轮未重复） |
| `step2_result.md` §1「13 个 `sp_*` 明文 schema」 | ⚠️ 需勘误为 27 结构块 + 加密字段块（见 §4） |
| 章程 T2「已失败 1 次（FIXED_KEY / 文件头 16B 均乱码）」 | ✅ 已破，原因是**偏移取错**（真字段块在 `base+64`，非 `+16`/`+48`）+ **key 用错**（应用 `[16:32]` 解出的载荷 key，不是 MD5 hash） |
| `configinfonew` 云门 / 26 真实格式候选 / `fe01…` 到设备 / T0 实机包 | ❌ 仍开放，不属 T2 范围 |

---

## 8. 产物

- `pat_decode_T2.py` —— 完整解密 + 结构/字段解析脚本（可复跑，参数可选 `.pat` 路径）
- `pat_T2_out.txt` —— 27 结构元数据、6 个目标结构 hexdump、全量字段名汇总
- 本档 `必读_T2_pat字段块完整解密与onoff结论.md`

> 全程未碰设备、未抓包、未下发 on/off。
