# Bluetooth_Sniffer

ANTSDR-E310 上的当前蓝牙抓包工程，固件版本是 SNF10。一块 FPGA 同时做 Classic BR/EDR 和 BLE 1M/2M 的信道化、解调、成帧，再由板上固件经网口送到电脑。


## 使用说明

从生成比特流到下载开发板的步骤写在 [docs/使用说明.md](docs/使用说明.md)。顺序是：

1. 用 Vivado 2022.2 打开 `hdl/projects/antsdre310/antsdre310.xpr`，生成比特流，并导出带比特流的 `system_top.xsa`。
2. 用 Vitis 2022.2 基于这份 XSA 建立平台，导入 `fw/src` 后编译。
3. 开发板上电并接上 JTAG，选择 **Launch on Hardware** 下载。这种方式掉电后需要重新下载。

电脑端抓包命令也在那份说明的最后一节。

## 数据流

AD9361 采样后分成两路：48 通道覆盖 Classic 和 BLE 1M，24 通道覆盖 BLE 2M。两路都进入 `bt_sniffer_48ch_engine`。BLE 1M 和 2M 各有一套解调与成帧，Classic 另有一套。固件把帧打成 UDP 发给 `bt_live_udp_receiver.py`。

## 目录

- `rtl/`：当前 Verilog，以及 24/48 通道滤波器系数
- `hdl/projects/antsdre310/antsdre310.xpr`：Vivado 2022.2 工程，用 Vivado 直接打开
- `hdl/library/`：该工程依赖的 ADI IP
- `fw/src/`：当前裸机固件。用 `system_top.xsa` 在 Vitis 2022.2 里新建平台后再加入这些源文件
- `tb/`：当前模块的仿真
- `sim_data/`：仿真输入。实时抓包也会写到这里
- `docs/使用说明.md`：Vivado 生成比特流、Vitis 编译和 JTAG 下载
- `.agents/skills/ellisys-bttrp-export/SKILL.md`：Ellisys `.bttrp` 和 Wireshark `.pcap` 导出规则
- `docs/snf10.md`：当前行为和尚未重新上板的边界
- `docs/classic_bt_guide.md`：Classic 抓包说明

## 电脑端

```powershell
cd E:\projects\FPGA_Works\Bluetooth_Sniffer
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

一键实时扫描空口活跃链路（未知 MAC 时打开 `htop` 风格原地刷新看板，支持 `↑↓/PgUp/PgDn` 翻页查看全部条目、`0/1/2/3` 分类筛选，按 `q`/`Ctrl+C` 退出汇总，默认不落盘；也可加 `--scan-ui log` 切增量事件行模式）：

```powershell
.\.venv\Scripts\python.exe bt_live_udp_receiver.py --board-ip 192.168.1.10 --bind-ip 192.168.1.100 --scan-links
```

BLE 1M/2M 抓包。识别到当前固件后会打开 BLE 跳频，并导出 BLE 的 `.bttrp` 和 `.pcap`：

```powershell
.\.venv\Scripts\python.exe bt_live_udp_receiver.py --board-ip 192.168.1.10 --bind-ip 192.168.1.100 --ble-only --ble-mac DA:ED:54:42:29:4B --duration 30 --out-prefix sim_data/ble_live
```

只要固定在 2422 MHz、不让 BLE 跳频时，加上 `--ble-no-hop`。已知连接接入地址时使用 `--ble-aa 1:0x50655DAB:0xA1B2C3`。

Classic 双向抓包（输出自动归档到 `sim_data/YYYYMMDD_HHMMSS-HHMMSS/`，默认只打印关键里程碑，加 `--log-level detail` 查看详细日志）：

```powershell
.\.venv\Scripts\python.exe bt_live_udp_receiver.py --board-ip 192.168.1.10 --bind-ip 192.168.1.100 --pair AA:BB:CC:DD:EE:FF 11:22:33:44:55:66 --duration 0 --out-prefix sim_data/classic_live
```

更多抓包参数、SC 加密握手说明、离线扫描（`bt_air_link_scanner.py`）与排查见 [docs/使用说明.md](docs/使用说明.md)。

回归：

```powershell
.\.venv\Scripts\python.exe -B -m unittest test_bt_bredr_decoder test_bt_l2cap_validator test_bt_classic_hop_tracker test_bt_live_udp_receiver
```

这个目录没有新的比特流。`system_top.xsa` 是整理前已经导出的硬件描述，不能用来判断后来的源码修改是否已经上板。
