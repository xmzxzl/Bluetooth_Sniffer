# SNF10 当前行为

版本字是 `0x534E4641`。板上同时有：

- 48 通道，1 MHz 间隔，用于 Classic BR/EDR 和 BLE 1M
- 24 通道，2 MHz 间隔，用于 BLE 2M
- AD9361 48 MSPS 宽带 RX FIR 默认使能（64 阶 Type-II 对称、`dec=2` 替代半带抽取，`ADC=576 -> Dec3=192 -> HB2(旁路)=192 -> HB1=96 -> RX FIR(÷2)=48 MSPS`；通带 `0..22 MHz` 平坦度 `-0.40..+0.12 dB`，混叠阻带 `25.8..48 MHz` 抑制 `<= -51.7 dB`），支持通过 UDP 命令 `RXFIR 0` / `RXFIR 1` / `RXFIR` 在线开关与查询
- BLE 接入地址容错、40 信道跳频、`BLE TRACK` / `BLE HOP` / `BLE AA`
- Classic 跳频、双向 Page Watch、`phy=5` Complex IQ

BLE 解调在 `rtl/tdm_ble_sync_framer.v` 和 `rtl/pl_ble_hop_controller.v`。1M 帧的 PHY 码是 0，2M 帧的 PHY 码是 2。电脑端由 `ble_sniffer_stage3_host.py` 解析 PFBS 帧，区分广播和连接，并写出 Ellisys LE `.bttrp` 与 Wireshark `DLT=256`。

## 已核对的电脑端行为

- 只从 CRC 和 BCH 都通过的 FHS 学习地址。
- 角色切换按旧主设备时钟处理 Instant，失败、超时或断连会撤销。
- HEC 未通过的包不刷新跟踪状态。
- 离线时钟按时间分段，不用最后一次连接的时钟去解释更早的一段。
- `--pair` 按真实发送方向导出，不把参数顺序当成主从。
- ID 包单独计数，不算 HEC 或 CRC 通过。NULL/POLL 只计 HEC。
- 默认 Raw-OTA 不补帧、不去重，坏头不写成 ID。
- UDP 序号按 32 位回绕做有限重排，缺口两侧不拼成一帧。

## 尚未完成

这次整理没有重新综合，也没有烧录。旧比特流和旧 ELF 的版本字与源码相同，单靠 ACK 不能证明板上已经是这份源码。Classic 双向连接和 BLE 2M 都还需要同一份 PL/PS 重新上板后实测。现有约束下的布线结果不能当成全部时序签核。
