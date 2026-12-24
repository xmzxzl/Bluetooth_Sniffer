---
name: ellisys-bttrp-export
description: >-
  Use this skill whenever generating, debugging, or verifying Ellisys Bluetooth
  Analyzer `.bttrp` over-the-air import files (both Classic BR/EDR
  `ItemFormat:BrEdr version=1.0` and BLE `ItemFormat:LE version=1.1`) or
  Wireshark Bluetooth baseband `.pcap` files (`DLT=255` / `DLT=256`),
  especially when decoding mid-stream Classic BR/EDR captures, fixing empty
  Ellisys overview views, unlocking `Channels -> BR/EDR` via Piconet Bootstrap
  (`FHS`), enabling Classic E0 Link Key decryption (`Role-Switch Bootstrap`,
  fixing `Key: Not applicable`, Windows Link Key byte order, E0-encrypted EDR
  payload preservation), or verifying Classic BT BCH(64,30) Sync Words,
  whitening LFSR, HEC CRC-8, and CRC-16 bit order.
---

# Ellisys `.bttrp` & Bluetooth OTA Export Skill

This skill codifies the hardware- and Ellisys-verified formats and procedures
for exporting Classic Bluetooth BR/EDR and BLE over-the-air captures into
**Ellisys Bluetooth Analyzer** (`.bttrp`) and **Wireshark** (`.pcap`).

---

## 1. Ellisys Classic BR/EDR `.bttrp` Format (`ItemFormat:BrEdr version=1.0`)

Verified byte-for-byte against official Ellisys-exported `HfpSco.bttrp` and
real AD9361 OTA A2DP captures:

```text
FileFormat:Bluetooth version=1.0

ItemFormat:BrEdr version=1.0
Declare bdaddr='00:00:0C:CA:5F:37'
Declare bdaddr='00:00:7D:CD:38:21'
Item time=0 accesscode="CD 38 21" rawencoding=fec_decoded rssi=-45 rfchannel=18 clock=0
Item time=625000 accesscode="CD 38 21" rawencoding=fec_decoded rssi=-45 rfchannel=37 clock=66 rawdata="90 8C 02 ..."
Item time=4375000 accesscode="CA 5F 37" rawencoding=fec_decoded rssi=-32 rfchannel=12 rate=edr clock=1088 rawdata="D9 24 02 ..."
```

### Required Rules
- **Line endings**: Use CRLF (`newline="\r\n"`), ASCII encoding.
- **`Declare bdaddr`**:
  - Ellisys Bluetooth Analyzer 5.0.9657 imports `Declare bdaddr` with NAP and LAP bytes little-endian and UAP unchanged. Write display address `E0:0A:F6:84:8C:7E` as `0A:E0:F6:7E:8C:84`. Display-order declarations leave the piconet unbound and make HEC use the placeholder UAP.
  - Declare every known full address. This analyzer keeps multiple `Declare bdaddr` lines, and each device UAP is required for that access code's HEC.
  - Older notes that Ellisys retains only the last `Declare bdaddr` do not match 5.0.9657. Keep the primary piconet address last, and still emit the other known addresses.
- **`time=<ns>`**: Strictly monotonically increasing integer nanoseconds (normalized so the first `Item` starts at `time=0`, bumping ties by `+1000 ns`).
- **`accesscode="<B0> <B1> <B2>"`**: **3-byte Little-Endian LAP** (e.g., `LAP = 0x375FCA` → `"CA 5F 37"`).
- **`rawencoding=fec_decoded`**: Mandatory when providing FEC-decoded header/payload bytes.
- **`rfchannel=<0..78>`**: Physical Classic BT RF channel (`f_MHz - 2402`).
- **`rate=edr`**: Include for EDR packets (`2-DH1/3/5`, `3-DH1/3/5`, `2-EV3/5`, `3-EV3/5`); omit for BR GFSK packets (`ID`, `NULL`, `POLL`, `FHS`, `DM1`, `DH1`, `DM3`, `DH3`, `DM5`, `DH5`, `EV3`, `EV4`, `EV5`).
- **`clock=<clk28>`**: 28-bit Bluetooth native clock `CLK[27:0]` (`312.5 µs` ticks, `+2` ticks per `625 µs` slot):
  - Master TX slot: **even** (`clk % 4 == 0`)
  - Slave TX slot: **odd** (`clk % 4 == 2`)
  - When exact 28-bit `CLK[27:0]` is recovered (`--solve-clk27` or `--track-lap`), preserve `base_clk_offset = 0` so Ellisys E0/AES-CCM decryption matches the true clock.
- **`rawdata="..."`**:
  - Omit `rawdata` completely for header-less `ID` packets.
  - Otherwise: **3-byte Little-Endian 18-bit BR Header** (`struct.pack("<I", hdr18 & 0x3FFFF)[:3]`) followed by de-whitened payload + 2-byte CRC-16 (omit payload for `NULL`/`POLL`).
  - When exporting for Ellisys decryption with a known Link Key (`--keep-encrypted`), preserve the full captured burst payload+CRC bytes once EDR sync is locked (do NOT filter/truncate E0-encrypted ACL by ciphertext `LLID`/`LENGTH`; see §8) and pass `--esco-len 5:60` for encrypted mSBC eSCO. Without a Link Key, keep unverified encrypted bursts as 3-byte headers so Ellisys does not flag bogus Payload Errors.

---

## 2. Mid-Stream Classic BR/EDR Piconet Bootstrap (Unlocking `Channels -> BR/EDR`)

### Symptom
When importing mid-stream Classic BR/EDR ACL/A2DP traffic with no captured `FHS` packet:
1. Ellisys groups all packets under **`Undetermined Baseband Traffic`** (`Central: Unknown BD_ADDR <-> Peripheral: Unknown BD_ADDR`).
2. The `Piconets` pane stays empty.
3. The **`BR/EDR` button in the `Channels` pane is greyed out / unclickable**.

### Fix: Atomic 5-Frame Piconet Bootstrap + Quiet-Gap Scheduler (Unlocking `Channels -> BR/EDR`)
For each tracked non-GIAC/LIAC active `(LAP, LT_ADDR)` lacking a real 18-byte CRC-verified `FHS` in the capture, emit an **atomic 5-frame** `PageResp -> FHS -> FHS_ACK -> POLL -> NULL` sequence (matching `stage5_real_bredr.bttrp`; do NOT prepend an extra `rfchannel=37` Page ID frame, and ensure **ZERO** real packets from any other device interleave inside the 5 frames!):

1. **Multi-device scheduling**: Place early devices in the clean pre-traffic preamble; for late-starting devices (`>= 150 ms` after capture start), search backwards with `bisect_left` for a `>= 2.6 ms` traffic-free quiet gap within `~500 ms` before that device's first real packet.
2. **Clock alignment**:
   - When exact 28-bit `CLK[27:0]` is known and large enough, keep `base_clk_offset = 0` so decryption (`E0`/`AES-CCM`) uses the true clock.
   - Otherwise shift that LAP's clocks up by a **multiple of `128`** (`clk_poll >= 1024`) so `CLK[6:1]` and Master/Slave slot parity (`clk % 4`) are preserved.
3. Let `first_clk = (p0.clock_28 + base_clk_offset_by_lap[lap]) & 0x0FFFFFFF`, `clk_poll = first_clk - dt_ticks` (`dt_ticks = 4*k + (p0_clk_raw & 2)`), `clk27_2_fhs = (clk_poll - 4) >> 2`.
4. Declare each known address with `ellisys_declare_bdaddr` (`00:00:7D:CD:38:21`, or the supplied full `--slave-addr`) and emit the 5 atomic frames:
   - `t_poll - 1,875,000 ns`: Page Response `ID` (`accesscode="CD 38 21"`, `clock=0`, `rfchannel=18`)
   - `t_poll - 1,250,000 ns`: Master `FHS` (`accesscode="CD 38 21"`, `clock=66`, `rfchannel=37`, 23-byte `rawdata` from `build_fhs_rawdata(..., master_nap=...)`)
   - `t_poll - 625,000 ns`: Slave `FHS` ACK `ID` (`accesscode="CD 38 21"`, `clock=0`, `rfchannel=22`)
   - `t_poll`: Master `POLL` (`accesscode=<master_ac>`, `clock=clk_poll`, `LT_ADDR`, `TYPE=1`, `FLOW=1`, `ARQN=0`, `SEQN=1`, `HEC(master_uap)`)
   - `t_poll + 625,000 ns`: Slave `NULL` ACK (`accesscode=<master_ac>`, `clock=clk_poll+2`, `LT_ADDR`, `TYPE=0`, `FLOW=1`, `ARQN=0`, `SEQN=1`, `HEC(master_uap)`)
5. Keep each real packet shifted by `real_time_offset_ns` and normalized so file timestamps begin at `time=0` (`ts_out = ts - min_ts`).

### Stage 5E: Full Packet Coverage (`eSCO` + `BR-in-EDR`) & Ellisys Link Decryption
To unlock upper-layer `LMP`, `RFCOMM (AT+CLCC)`, and `Audio (eSCO mSBC)` in Ellisys:
- Demodulate **eSCO** (`2-EV3/3-EV3/EV3/EV4/EV5`, use `--esco-len 5:60` for encrypted mSBC 60B frames), **BR multi-slot ACL** (`DM3/DH3/DM5/DH5`), and **GFSK `DM1`/`FHS` inside EDR-8bPhase captures** (`demod_gfsk_from_phase_stream()`).
- Export with `--keep-encrypted --edr-phase 1 --master-addr <48b> --slave-addr <48b> --solve-clk27` (or live `--track-lap`), then provide the 16-byte Link Key in Ellisys **`Security`** (or `HCI Injection` via `btsnoop`).

---

## 3. Verified Classic Bluetooth Bit Conventions

All four primitives below are verified bit-for-bit against Ellisys `HfpSco.bttrp` and real OTA captures:

1. **64-bit Sync Word (BCH(64,30))**:
   - `barker = 0x13 if (lap & 0x800000) else 0x2C`
   - `pn64 = 0x83848D96BBCC54FC`
   - `g_bch = 0x585713DA9` (`0o260534236651`)
   - **FHS Payload bits `[33:0]`**: Equal directly to `lap_to_sync_word(master_lap) & ((1 << 34) - 1)` (**WITH** `pn64` XOR already applied!). Bits `[63:62]` (`SP`) must be `2` (`10b`).
2. **Classic Whitening LFSR (Core Spec Vol 2 Part B §7.2)**:
   - Initial 7-stage state: `s = [CLK1, CLK2, CLK3, CLK4, CLK5, CLK6, 1]` (LSB `CLK1` at stage 0, fixed `1` at stage 6).
   - Output bit `b = s[6]`; next state `[b, s[0], s[1], s[2], s[3] ^ b, s[4], s[5]]` ($g(D) = D^7 + D^4 + 1$).
   - **Blind UAP recovery alias**: Because `CLK6` (`0x20`) never generates a carry mod 64, `(clk0, UAP)` and `(clk0 ^ 0x20, UAP ^ 0xD6)` always tie in HEC voting; break the tie by preferring `FLOW == 1` and standard ACL packet types (`NULL`, `POLL`, `DM1`, `DH1`, `2-DH3`, `3-DH3`).
3. **Classic Header CRC-8 HEC (Vol 2 Part B §7.1.1)**:
   - `reg = [(uap >> i) & 1 for i in range(8)]`, taps `{0, 1, 2, 5, 7}` ($g(D) = D^8 + D^7 + D^5 + D^2 + D + 1$), output `reversed(reg)`.
4. **Classic Payload CRC-16 (Vol 2 Part B §7.1.1 Fig. 7.2)**:
   - **Critical**: Initialize `UAP` in the **LOWER** 8 stages (`0..7`), NOT upper stages (`8..15`):
     `reg = [(uap >> i) & 1 for i in range(8)] + [0] * 8`
   - Feedback taps `{0, 5, 12}` ($g(D) = D^{16} + D^{12} + D^5 + 1$), output `reversed(reg)`.

---

## 4. Ellisys BLE `.bttrp` Format (`ItemFormat:LE version=1.1`)

Implemented in [bttrp_pcap_exporter.py](../../../bttrp_pcap_exporter.py):

```text
FileFormat:Bluetooth
version=1.0

ItemFormat:LE version=1.1
Item time=0 aa=0x8E89BED6 rssi=-48 rfchannel=0 phy=1Mbps rawdata="00 25 ..."
```

- `rfchannel` is physical BLE RF channel `0..39` (`(f_MHz - 2402) / 2`: Adv Ch37 → `0`, Adv Ch38 → `12`, Adv Ch39 → `39`).
- `rawdata` contains de-whitened PDU bytes + 3-byte CRC-24.
- `phy`: `phy=1Mbps`, `phy=2Mbps`, `phy=Coded coding=Coded2`, or `phy=Coded coding=Coded8`.

---

## 5. Ellisys UI Verification & Troubleshooting Checklist

1. **Import path**: `File -> Import -> Bluetooth packets -> Select .bttrp`.
2. **Table appears completely empty after import**:
   - Check top toolbar filter: switch **`Filtering: Exclude Background`** → **`Filtering: Keep All`** (otherwise Ellisys hides `NULL`/`POLL`/unacknowledged frames).
3. **Inspect per-packet RF Channel / RSSI**:
   - Click **`Channels` → `BR/EDR`** for channel histogram (requires Piconet Bootstrap if mid-stream).
   - Click **`Details`** tab (next to `Piconets` / `Channels`) for per-packet `RF Channel`, `RSSI`, `Clock`, `Access Code`, and `Baseband Header`.
   - Right-click the `BR/EDR Overview` column headers to show `RF Channel` and `RSSI` inline.
4. **Wireshark cross-check & `.cfax` note**:
   - Export parallel Wireshark `.pcap` (`DLT=255` `LINKTYPE_BLUETOOTH_BREDR_BB` with exact 22-byte header for Classic; `DLT=256` `LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR` for BLE).
   - `.cfax` is Teledyne LeCroy Frontline WPS's closed binary container; export `.pcap` and convert via Frontline WPS if `.cfax` is needed.

---

## 6. Classic BR/EDR Link Key Decryption & Single-Connection Role-Switch Bootstrap

### Root Cause of `Key: Not applicable`
When `Central -> Peripheral` sends `LMP_au_rand` challenging the Peripheral, Ellisys must know the Peripheral's **complete 48-bit BD_ADDR (including 16-bit NAP)** to compute the E1 authentication key. If only Central NAP is present (`Peripheral: xx:xx:...`), `Security -> Key` stays greyed out (`Not applicable`).

### Disproven Approaches (Do NOT Repeat)
1. Adding a display-order `Declare bdaddr` line. Ellisys 5.0.9657 reads NAP and LAP little-endian, so a display-order declaration does not bind the peer address.
2. Injecting a GIAC Inquiry Response `FHS` (separate Inquiry listener, does not bind to the ACL connection's Peripheral).
3. Emitting a second standalone `Paging` + `FHS` + `LMP_detach` before the main connection (either creates a disconnected device or gets ignored).
4. Sending `LMP_slot_offset` alone without completing the Role Switch.

### Verified Fix: 15-Frame Single-Connection Role-Switch Bootstrap
Modeled byte-for-byte on official `A2dpMusicStreaming.bttrp` (`L8570..L8636`), implemented in `write_ellisys_bredr_bttrp()` when `--master-addr <48b>` and `--slave-addr <48b>` are provided:
1. **`Declare bdaddr`**: Full 48-bit addresses in Ellisys import byte order, primary piconet address last.
2. **Slave-as-Old-Master Paging**: `ID` -> `FHS` (carrying full 48-bit **Slave** BD_ADDR including NAP) -> `ID` ACK -> `POLL` -> `NULL`.
3. **Pre-Switch LMP Signaling**:
   - `LMP_slot_offset` (`op=52, tid=1 -> 0x69`, 6B LE Master BD_ADDR) **must precede** `LMP_switch_req`.
   - `LMP_switch_req` (`op=19, tid=1 -> 0x27`, `switch_instant = clk_sw >> 1`) -> `LMP_accepted(19)` -> `NULL`.
4. **Role-Switch `FHS` & `ID` ACK**:
   - Call `build_fhs_rawdata(..., hdr_lt_addr=LT_ADDR, hdr_seqn=1)` so header is `0x91` (with `LT_ADDR`, NOT `0x90`), `clock = switch_instant << 1`, and `rfchannel = bt_hop_connection(old_master, clock >> 1)`.
   - Role-Switch `ID` ACK **must** use the **same `rfchannel`** as the Role-Switch `FHS` and **`clock=0`**.
5. **Post-Switch Continuation & Handshake Guards**:
   - Emit New Master `POLL` + New Slave `NULL` (`rfchannel = bt_hop_connection(new_master, clock >> 1)`) aligned to the real capture clocks.
   - Preserve/complement the full 4-transaction E0 security handshake (`LMP_au_rand`, `LMP_sres`, `LMP_encryption_mode_req(0x01)` + `LMP_encryption_key_size_req(0x10)` + `LMP_accepted(15)`, `LMP_start_encryption_req`).
   - On clock-locked LAPs, **never** fall back to 64-seed brute-force search (`clk < 1M` glitches break Ellisys connection tracking).

---

## 7. Windows Classic Link Key Extraction & Byte Order

1. Query Classic Link Keys under an elevated PowerShell prompt (requires PsExec):
   ```powershell
   psexec -s reg query HKLM\SYSTEM\CurrentControlSet\Services\BTHPORT\Parameters\Keys\<host_mac>
   ```
   Classic Bluetooth Link Keys are stored directly under `<host_mac>` as `<peer_mac> REG_BINARY <32-hex>`.
2. **Byte Order (CRITICAL)**: Windows Registry stores the 16-byte Link Key in **reversed byte order** vs Ellisys `Security Details`. You **must reverse all 16 bytes** (or click **`Reverse`** in the Ellisys Key dialog) to unlock a green **`ACO`** and decrypt payloads.

---

## 8. E0-Encrypted EDR ACL Payload Header Pitfall

- Classic Bluetooth E0 encrypts the **2-byte ACL Payload Header (`LLID`, `FLOW`, `LENGTH`) + Payload + CRC-16** (encrypted before whitening).
- In `--keep-encrypted` mode, when CRC-16 fails (i.e., packet is E0-encrypted), **do NOT** validate or truncate the burst length using the decrypted-without-E0 ciphertext `LLID`, `RFU`, or `LENGTH` bits:
  - Filtering on ciphertext `LLID`/`RFU` drops valid encrypted `2-DH5`/`DM1` packets to 3-byte headers (`Payload Error` in Ellisys).
  - Truncating to ciphertext `LENGTH` (`<= max_spec_len`) corrupts ~7% of valid encrypted `2-DH5` bursts even when `sync >= 0.85`.
  - Keep the full captured burst bytes whenever EDR sync locks cleanly (do not gate `fallback_e0` behind an overly strict threshold above the sync acceptance threshold).

- **Raw-OTA export (`raw_ota=True`, the live and CLI default for `_raw_ota_bredr.bttrp`)**:
  - Write only captured, representable frames. Do not add a piconet bootstrap, role-switch completion, inferred LMP, exclusion windows, or deduplication. A bad header must not be turned into an `ID`.
  - `ota_mac_complete=True` is a separate explicit mode. It can insert the minimal role-switch sequence before a real even-slot master `POLL`, but `raw_ota=True` forces that mode off.

---

## 9. Automated Ellisys Verification (`bta_remote_api`) & Validation Commands

Inspect `.bttrp` files directly with the real Ellisys analyzer engine (zero manual GUI dragging) via [`scripts/verify_ellisys_bttrp.py`](file:///E:/projects/FPGA_Works/BT_PFB/scripts/verify_ellisys_bttrp.py) in the original tree. That script and `bta_remote_api` were not copied into `Bluetooth_Sniffer`. It loads `bta_remote_api/Sdk/Analysis/Python/ReferenceSource` without extra pip installs:
- **Critical Executable Path**: Always let `ea.launch()` use `C:\ProgramData\Ellisys\Ellisys Bluetooth Analyzer\Updates\current\Ellisys.BluetoothAnalyzer.exe` (`/hidden /norecovery /config:volatile`). Do **NOT** pass `C:\Program Files (x86)\Ellisys\Ellisys Bluetooth Analyzer\Ellisys.BluetoothAnalyzer.exe` (it is an older launcher stub that times out on Remote Control startup).

```powershell
cd E:\projects\FPGA_Works\BT_PFB
.\.venv\Scripts\python.exe scripts/verify_ellisys_bttrp.py `
  --link-key E0:0A:F6:84:8C:7E 64:8F:DB:AD:E9:FC F56D3D3A8ACCC79C7467391EB3DAE57B `
  --export-audio sim_data/ellisys_audio sim_data/live_stage9_pair_v2_raw_ota_bredr.bttrp
.\.venv\Scripts\python.exe bt_bredr_decoder.py --self-test-5e
.\.venv\Scripts\python.exe -c "import bt_bredr_decoder as d; got = d.build_fhs_rawdata(0x66C8F4, 0xDC, 0x7D, 1, 930539, master_nap=0x001A, cod=0x5A0204, sr=1); assert got == bytes.fromhex('90 8C 02 D6 70 5D BD D3 23 9B 91 DC 1A 00 04 02 5A 59 97 71 00 57 C8'); print('FHS 23B PASS')"
.\.venv\Scripts\python.exe bt_bredr_decoder.py --bin sim_data/live_hop_track.bin --out-prefix sim_data/live_hop_track
```
