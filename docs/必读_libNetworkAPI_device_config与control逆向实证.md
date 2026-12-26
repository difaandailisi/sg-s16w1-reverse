# 必读 · libNetworkAPI.so device_config / device_control 逆向实证

> 时间：2026-11-12 13:34–13:43 | 工具：IDA 9.5 32-bit（ida.exe）+ Hex-Rays | So：`libs/libNetworkAPI.so`（ARM 32-bit, 288240B）
> 触发：用户指定"下一步最高性价比 = IDA 反编译 networkapi_device_config"

---

## 0. 一句话结论（颠覆性）

**`networkapi_device_config` 不是"云端配置下发"，而是"本地设备属性写盘"（name/lock/timeout → `.bl`/`.pat` 文件）。**
**`networkapi_device_control` 的真实机制是"执行 `.bl` 文件内嵌的 Lua 脚本"来构造并发送本地指令。**
**TFB 加密与 `configinfonew` 的云端 HTTP 请求无关** —— TFB 只用于本地 `device_pair` / `device_send_data`。

---

## 1. JNI 入口是空壳，真逻辑在内部函数

| JNI 包装器 | 转发到 | 说明 |
|---|---|---|
| `Java_..._networkapi_1device_1config` (0x2CA88) | `networkapi_device_set_info` (0x26C80) | 仅做 jstring→cstr 转换 |
| `Java_..._networkapi_1device_1control` (0x2CDFC) | `networkapi_device_control` (0x273E0) | 仅做 jstring→cstr 转换 |

---

## 2. networkapi_device_set_info（device_config 本体）反编译要点

```c
networkapi_device_set_info(a1, a2/*JSON*/, a3, a4) {
    Object = BLJSON_CreateObject();
    sub_23A58(a1, v53);                 // 解析设备上下文(type等)
    v11 = BLJSON_Parse(a2);
    // 必填字段校验：
    //   "name"   → 字符串
    //   "lock"   → 布尔
    //   "ltimeout"/"rtimeout"/"sendcount" → 数字(可选)
    snprintf(s, 0x3E, "%s", name);
    v37 = bl_device_set_info(v53, s);   // ★ 本地写盘，无网络、无加密
    // 返回 {"code":0,"msg":"success","name":..,"lock":..}
}
```
**结论：config 是写本地设备属性，与云端 configinfonew 请求无直接关系。**

---

## 3. networkapi_device_control（控制本体）反编译要点 —— 关键！

```c
networkapi_device_control(a1/type, a2/JSON, a3, a4) {
    sub_23A58(type, v50);                       // 解析设备 type
    snprintf(v51, "%s%d.bl",  globalpath, v50[3]);  // 读 .bl
    snprintf(v52, "%s%d.pat", globalpath, v50[3]);  // 读 .pat 协议模板
    if (access(v52)!=0) → "pattern file not exist"
    sub_24990(v52, ..., v47, v48);              // 解析 .pat
    sub_23DB8(v51, v49, &v46);                 // ★ v46 = 从 .bl 取出的 Lua 源码
    L = luaL_newstate(); luaL_openlibs();
    luaL_loadbufferx(L, v46, strlen(v46), "broadlink", 0);  // ★ 执行 Lua
    lua_pcallk(L, 0,0,0,0,0);
}
```
**核心发现：开关/控制的字节组包逻辑不在 C 代码里，而在 `.bl` 文件内嵌的 Lua 脚本中。**
→ 这解释了此前在 C 层始终找不到 on/off 字段结构的原因：它是动态脚本化的。

---

## 4. TFB 加密族（已完整反编译）— ⚠️ 15:xx 更正：实质是标准 AES-128-CBC

> 🔴 **算法定性更正（见 `必读_10038_bl解密突破与Lua真实帧.md`）**：本档早期把 TFB 判成「自研算法 / 非 AES」是**错的**。`networkapi_tfb_setkey_enc/dec` + `networkapi_tfb_crypt_ecb/cbc` 就是标准 AES 的密钥调度与 CBC；静态 S-box 表全 `0xFF` 是 `sub_7154()` 运行时生成，所以静态看像自研。已用标准 `cryptography` 的 AES-128-CBC 两层解密 `.bl` 成功（399 行 Lua，`FIXED_KEY=3a211807bc5a93e2d42d8037e48a987a`、`IV=562e17996d093d28ddb3ba695a2e6f58`）。
> `networkapi_ftbc_encode/decode` 是自定义表的 Base64（这句本身成立）；`networkapi_bltcrypt`「类 Salsa/ChaCha 流密码」是当时的猜测、未复核，**不作为结论**。
> 下表保留原始反编译记录（函数地址 / 作用 / xref 仍有效），仅**算法定性**按上更正。

| 函数 | 地址 | 作用 |
|---|---|---|
| `networkapi_tfb_setkey_enc/dec` | 0x73A0 / 0x7594 | 密钥调度，支持 128/192/256（rounds 10/12/14），`byte_47138` S-box + `unk_47110` 常量表 |
| `networkapi_tfb_crypt_ecb` | 0x76C0 | 轮函数（4 查表 XOR，Feistel/SPN 类） |
| `networkapi_tfb_crypt_cbc` | 0x7FA8 | 标准 CBC（IV 异或 + ECB + 链式） |
| `bl_data_tfb_encrypt` | 0x83F4 | `setkey_enc(key,128)` + `crypt_cbc` → **TFB-128-CBC** |
| `bl_tfb_data_pack` | 0x84F0 | TFB 打包（调 bl_data_tfb_encrypt + bl_getcsum） |
| `bl_data_pack` | 0x8740 | 明文打包（调 bl_getcsum） |
| `bl_tfb_checksum` | 0x83B8 | 调 `bl_getcsum(a1+8, len-8)` 比较 |
| `bl_getcsum` | 0x8350 | **16 位累加和**：`sum=0xBEAF; while(...) sum=(sum+byte)&0xFFFF` |
| `networkapi_ftbc_encode/decode` | 0x8068/0x8104 | 自研 Base64（`aAbcdefghijklmn` 表 + `=` 填充） |
| `networkapi_bltcrypt` | 0xBCA4 | 类 Salsa/ChaCha 流密码（疑似本地存储加密，与云端无关） |

**TFB 调用者（xref 实证）：**
- `bl_data_tfb_encrypt` ← 仅 `bl_tfb_data_pack`
- `bl_tfb_data_pack` ← `bl_device_pair`(0x9D44) / `bl_device_datapack`(0xA718) / `bl_device_send_data`(0xA884)
- `bl_data_pack` ← `bl_device_network_state` / `bl_batch_onserver_check` / `bl_device_send_data` / ...
- `bl_tfb_checksum` ← `bl_device_pair` / `bl_device_send_data`

**→ TFB 加密仅用于本地配对/发帧（局域网 UDP/TCP），与云端 HTTP 的 configinfonew 无关。**

---

## 5. configinfonew 字符串定位（重要否定）

在 `libNetworkAPI.so` 的 `.rodata` 中搜索 `configinfonew` / `configinfo` / `smartplug` / `web/` / `devID` / `sID` / `sign` / `aes` / `md5` —— **全部"无"**。
仅有的 token 字符串是 `lic=%s&uuid=%s&type=android&token=%s`（授权/登录用，非 configinfonew）。

**→ 确认：configinfonew 请求由 App 层（Java/Dex）或 libBLNetwork.so 构造，不在此 so。**

---

## 6. 其他内部函数（对照）

- `networkapi_device_send` (0x29620)：解析 `data`(hex 字符串) → `bl_device_send_data` 发二进制帧，回 `recvdata`/`recvbytes`。
- `networkapi_device_request` (0x28B48)：通用请求，同样走 `sub_23DB8`(取 Lua) + `lua_pcallk`。
- `networkapi_device_pair` (0x26580)：`bl_device_pair` → 返回 `id` + 16 字节 `key`（配对密钥）。
- `networkapi_device_state` (0x26728)：`bl_device_network_state` → `local/online/offline` + `address`。

---

## 7. 路线修正（最高性价比下一步）

C 层已挖到底：
- `device_config` = 本地写盘（无关云端）
- `device_control` = 执行 `.bl` 内嵌 **Lua**
- TFB = 本地局域网加密，与 configinfonew 无关

**真正"开关怎么组包 / on-off 字节结构"的答案在 `assets/10038.zip` 解出的 `.bl` 文件内嵌 Lua 脚本里**（10038 = 插座模板，已解包到 `assets_unpacked/`）。
下一步：Dump `assets_unpacked/10038/*.bl` 内嵌 Lua，看 `relaySwitch` / on-off 实际构造。

---

## 8. 产物
- `networkapi_config_ida_report.txt`（全套 JNI + TFB 反编译）
- `networkapi_setinfo_ida_report.txt`（set_info / control / bl_getcsum / send / request / pair / state 反编译）
- 本档
