# Classic Bluetooth BR/EDR 抓包分析指南

本指南说明 ANTSDR-E310 抓 Classic Bluetooth BR/EDR 时需要了解的链路行为，以及这些行为对抓包的影响。

---

## 1. 场景：TWS 耳机入盒断开 → 出盒自动回连

这是最常见的一类测试：手机和耳机连着，把耳机放回充电盒关盖，过一会儿再打开盒子取出耳机，耳机会自动回连手机。

### 1.1 整体时序

```mermaid
sequenceDiagram
    participant P as 手机
    participant E as 耳机
    Note over P,E: 连接态（手机为 Master，CAC = 手机 LAP）
    E->>P: L2CAP Disconnection Request（A2DP / AVRCP / HFP）
    E->>P: LMP_detach（原因码 0x13 或 0x15）
    P-->>E: 基带 ACK
    Note over P: 回到 Standby，周期性 Page Scan
    Note over E: 盒内充电，Classic 射频关闭
    Note over E: 开盖 / 取出，霍尔开关唤醒
    E->>P: Page ID（用手机 LAP，即 DAC）
    P-->>E: ID 应答
    E->>P: FHS（耳机 BD_ADDR + 耳机时钟）
    P-->>E: ID ACK
    Note over P,E: 连接态（耳机为 Master，CAC = 耳机 LAP）
    P->>E: LMP_switch_req（角色切换）
    Note over P,E: 连接态（手机为 Master，CAC = 手机 LAP）
    P->>E: LMP 鉴权 + 开启加密（复用旧 Link Key）
    P->>E: LMP_set_AFH
    P->>E: 重建 HFP / A2DP / AVRCP
```

> [!NOTE]
> 不同厂商的实现顺序会有差异，例如角色切换可能发生在鉴权之前，也可能在之后；有的组合不做角色切换。上图是最常见的顺序。

### 1.2 阶段一：耳机入盒，链路断开

**正常断开**（主流 TWS 用霍尔开关检测入盒关盖）：

1. 耳机先关闭上层通道：依次对 A2DP（AVDTP）、AVRCP、HFP（RFCOMM）发送 L2CAP `Disconnection Request`。
2. 耳机在基带层发送 **`LMP_detach`**，常见原因码：
   - `0x13`：Remote User Terminated Connection（用户主动断开）
   - `0x15`：Remote Device Terminated Connection due to Power Off（关机断开）
3. 手机回基带 ACK，双方释放 ACL 链路和 `LT_ADDR`。

**异常断开**（耳机直接掉电，或信号突然丢失，没发出 `LMP_detach`）：

- 手机作为 Master 继续发 `POLL`，但收不到应答。
- 等到 **Link Supervision Timeout** 超时后，手机单方面释放链路。规范默认值是 20 s，手机通常会把它配置得更短。
- 抓包现象：断开前有一串连续的 `POLL` 没有应答，之后链路上不再有任何包。

### 1.3 阶段二：断开后的双方状态

**手机：**

| 项目 | 状态 |
| :--- | :--- |
| Classic 链路状态 | 退出连接态，回到 **Standby** |
| Page Scan | **开启**，周期性扫描，等待已配对设备回连（典型参数：间隔 `1.28 s`，扫描窗 `11.25 ms`） |
| Inquiry Scan | 一般**不开启**，只有打开手机的“蓝牙设置”页面、设为可被发现时才开 |
| 主动 Page 耳机 | 一般**不会**持续主动去连已断开的耳机（部分手机断开后会短时间重试几次） |
| BLE | 部分手机后台仍会低占空比扫描 BLE 广播，用于弹窗或显示充电盒电量（如 iPhone、Android Fast Pair） |

**耳机（在盒内关盖充电）：**

| 项目 | 状态 |
| :--- | :--- |
| Classic 射频 | **关闭**，不开 Page Scan，也不开 Inquiry Scan |
| 空口表现 | Classic 频段完全静默 |
| 保持工作的部分 | 电源管理、充电管理、霍尔传感器（检测开盖） |
| 保存的信息 | 手机的 `BD_ADDR`、`Link Key`（掉电不丢） |

> [!TIP]
> 部分耳机在**开盖但未取出**时就会发 BLE 广播（用于手机弹窗），这时 Classic 链路可能还没建立。抓包时如果只看到 BLE 广播、没有 Classic 包，属于正常现象。

### 1.4 阶段三：耳机出盒，回连手机

**关键点：自动回连时，通常是耳机主动 Page 手机**，所以建链初期耳机是 Master，手机是 Slave。

#### 步骤 1：耳机唤醒

- 开盖或取出触发霍尔开关，耳机上电。
- TWS 左右耳完成内部同步（主耳、副耳角色确定）。
- 主耳读出保存的手机 `BD_ADDR` 和 `Link Key`。

#### 步骤 2：Page 建链（耳机 → 手机）

1. 耳机用**手机的 LAP** 生成 DAC（Device Access Code），在手机的 32 个 Page 信道上轮流发 `ID` 包（Page Train）。
2. 手机在某次 Page Scan 窗口里收到 `ID`，`625 µs` 后回一个 `ID` 应答。
3. 耳机在下一个时隙发 **`FHS`**，里面带：
   - **耳机的完整 `BD_ADDR`**（LAP + UAP + NAP）
   - **耳机的时钟 `CLK[27:2]`**
   - 分配给手机的 `LT_ADDR`
4. 手机回 `ID` 确认，之后双方进入连接态。此时：
   - Master 是耳机
   - 信道接入码 CAC 由**耳机的 LAP** 生成
   - 跳频序列由**耳机的地址和时钟**决定

> [!NOTE]
> 正常建链时 `FHS` 只发一次，持续约 366 µs。只有空口丢包时才会重发。

#### 步骤 3：LMP 协商、鉴权、加密

1. 交换基本信息：`LMP_version_req/res`、`LMP_features_req/res`、`LMP_host_connection_req`。
2. **鉴权**：用之前配对时保存的 Link Key，通过 `LMP_au_rand` / `LMP_sres` 完成鉴权，**不需要重新配对**。
3. **开启加密**：`LMP_encryption_mode_req` → `LMP_encryption_key_size_req` → `LMP_start_encryption_req`。
4. 完成后发 `LMP_setup_complete`。

> [!WARNING]
> 加密开启后，后续 LMP、L2CAP 和音频数据都是密文。如果抓包时没有 Link Key，Ellisys 只能看到包头和长度，看不到内容。

#### 步骤 4：角色切换（Role Switch）

手机为了统一调度 Wi-Fi 和蓝牙共存、管理 AFH，通常会马上把 Master 角色要回来：

1. 手机发 `LMP_switch_req`（有时带 `LMP_slot_offset`）。
2. 耳机同意后，新 Master（手机）发 `FHS`，告知自己的 `BD_ADDR` 和时钟。
3. 切换完成后：
   - Master 变成手机
   - **CAC 从耳机 LAP 变成手机 LAP**
   - 跳频序列改由**手机的地址和时钟**决定

> [!IMPORTANT]
> 角色切换后，链路的“身份”完全变了。如果抓包工具只盯着一个 LAP，就会在切换前后丢失一段数据。

#### 步骤 5：AFH 和业务连接重建

1. 手机作为 Master 发 **`LMP_set_AFH`**（79-bit 信道表 + 生效时刻 `AFH_instant`），避开 Wi-Fi 占用的信道。
2. 手机发 `LMP_max_slot` 等参数，允许使用 3 时隙、5 时隙长包。
3. 通过 L2CAP 依次重建业务：
   - **HFP**（RFCOMM 上的 AT 命令，例如 `AT+BRSF`、`AT+CIND`、电量上报 `AT+IPHONEACCEV`）
   - **A2DP**（AVDTP 协商编码器：SBC / AAC / LDAC 等）
   - **AVRCP**（播放控制、音量同步）
4. 空闲时进入 **Sniff 模式**（`LMP_sniff_req`）省电；开始播放音乐时用 `LMP_unsniff_req` 退出 Sniff，切换到 `2-DH5` / `3-DH5` 传音频。

---

## 2. 对抓包的影响和建议

### 2.1 回连过程中 LAP 会变化

| 阶段 | Master | CAC 使用的 LAP | 跳频依据 |
| :--- | :--- | :--- | :--- |
| Page（`ID`） | — | 手机 LAP（DAC） | 手机 LAP + 手机 Page Scan 时钟 |
| `FHS` 之后到角色切换前 | 耳机 | 耳机 LAP | 耳机地址 + 耳机时钟 |
| 角色切换之后 | 手机 | 手机 LAP | 手机地址 + 手机时钟 |

所以要抓完整的回连过程，**需要同时关注手机和耳机两个 LAP**。

### 2.2 `FHS` 对跳频跟踪的价值

- `FHS` 包**不加密**，直接带完整的 `BD_ADDR`（含 UAP）和 `CLK[27:2]`。
- 抓到 `FHS` 后，不需要盲破 UAP，也不需要暴力搜时钟，可以直接锁定跳频。
- 回连过程中有两个 `FHS` 值得抓：
  1. Page 阶段耳机发的 `FHS`：锁定“耳机为 Master”这一段。
  2. 角色切换时手机发的 `FHS`：锁定“手机为 Master”之后的正式链路。
- 单板 ANTSDR-E310 任一时刻只覆盖约一半频段，`FHS` 只发一次，命中率约一半。没抓到时，跟踪器会用后续的 `POLL` / `NULL` 包盲破兜底。

### 2.3 推荐抓包流程

1. **先抓好再开盖**：耳机还在盒里时就启动抓包，然后再开盖取出耳机，这样才能抓到 Page 和 `FHS`。
2. **两个 LAP 都填**：已知手机和耳机地址时，把两个 LAP 都放进关注列表，或者先用 All-MAC 混杂模式抓建链初期。
3. **带上完整地址**：导出时传 `--master-addr` 和 `--slave-addr`，Ellisys 里能直接显示双方完整地址。
4. **已知 UAP 时直接指定**：用 `--track-uap` 指定目标 UAP，跳过盲破，锁定更快。
5. **要看加密内容**：需要 Link Key，导出时加 `--keep-encrypted` 保留密文，在 Ellisys 里填入 Link Key 解密。

示例（以手机 `4C:82:0C:37:5F:CA` 为 Master 跟踪 30 秒）：

```powershell
cd E:\projects\FPGA_Works\Bluetooth_Sniffer
.\.venv\Scripts\python.exe bt_live_udp_receiver.py --board-ip 192.168.1.10 --bind-ip 192.168.1.100 `
    --track-lap 0x375FCA --track-uap 0x0C `
    --master-addr 4C:82:0C:37:5F:CA --slave-addr 30:4A:C4:60:60:05 `
    --keep-encrypted --duration 30 --out-prefix sim_data/tws_reconnect_30s
```

> [!NOTE]
> 上面的示例只跟踪手机 LAP，所以能抓到 Page 阶段（DAC 用的是手机 LAP）和角色切换之后的正式链路，**角色切换之前、耳机为 Master 的那一小段会漏掉**。如果要完整覆盖这一段，需要同时关注耳机的 LAP。

### 2.4 常见现象速查

| 现象 | 原因 |
| :--- | :--- |
| 断开前看到一串没有应答的 `POLL` | 耳机异常掉电，手机在等 Link Supervision Timeout |
| 入盒后 Classic 频段完全没有包 | 耳机射频已关闭，手机只在做 Page Scan（Page Scan 本身不发包） |
| 开盖后先看到 BLE 广播，没有 Classic 包 | 耳机先发 BLE 广播给手机弹窗，Classic 回连稍后才开始 |
| 回连初期 LAP 和后面的不一样 | 先是耳机为 Master，角色切换后变成手机为 Master |
| 回连后大量 Payload Error 或内容乱码 | 链路已加密，没有 Link Key 无法解密 |
| AirPods 等出现无法解析的宽带突发 | 苹果私有的 4 MHz 高速传输，超出 1 MHz 信道化带宽 |
