# Tactrix Openport 2.0 — implementation status

`device-tactrix` driver for the Openport 2.0 (`USB\VID_0403&PID_CC4D`).
Wire-protocol parser and frame layout ported from
[firefighter-19/tuneforge](https://github.com/firefighter-19/tuneforge/tree/master/crates/tuneforge-io/src/tactrix);
fast-init, READ_VBATT and the missing wire commands recovered from a USB
capture against the official Tactrix DLL.

## Status legend

| Tag | Meaning |
|---|---|
| `hw` | exercised on a real Openport 2.0 with a live ECU |
| `unit` | covered by unit tests in [`protocol.rs`](protocol.rs) (no hardware needed) |
| `stub` | code path exists but never exercised on hardware or in tests |
| `none` | not implemented; returns `DeviceError::NotSupported` |
| `n/a` | not supported by the hardware itself |

## J2534 v04.04 `Device` trait

| Method | Status | Notes |
|---|---|---|
| `open`                  | `hw`   | `ati` identify + `ata` attach handshake |
| `close`                 | `hw`   | closes all open channels, then `atz` |
| `connect`               | `hw`   | `ato<proto> <flags> <baud> 0`; auto-installs PASS-all filter on K-line |
| `disconnect`            | `hw`   | `atc<ch>` |
| `read_msgs`             | `hw`   | polls bulk input in short slices; accumulates `NormalStart`+`Normal*`+`RxEnd` frames; strips Tactrix K-line timestamps; strips CAN-ID prefix on multi-frame CAN |
| `write_msgs`            | `hw`   | `att<ch> <len> <txflags>`; uses Tactrix wire flag `0x40` for ISO15765 and for raw CAN only when J2534 `LOOPBACK=1` |
| `start_msg_filter`      | `hw`   | PASS / BLOCK / FLOW_CONTROL; keeps `atf` CAN wire flags aligned with `write_msgs`; validated against Honda K-line PASS-all, Honda/Subaru ISO15765 FC, and D-PDU raw CAN |
| `stop_msg_filter`       | `none` | Tactrix has no per-filter remove command; clear filters by reconnecting the channel |
| `start_periodic_msg`    | `none` | no on-device periodic-message engine |
| `stop_periodic_msg`     | `none` | (paired with above) |
| `set_programming_voltage` | `n/a` | Openport 2.0 has no programmable voltage pin |
| `read_version`          | `hw`   | firmware string cached at `open` (e.g. `"main code version : 1.17.4877"`) |
| `get_last_error`        | `hw`   | reflects every device-side failure surfaced through the trait |
| `ioctl`                 | mixed  | see ioctl table below |

## J2534 v05.00 additions

| Method | Status | Notes |
|---|---|---|
| `scan_for_devices` | `stub` | returns the count of attached `0x0403:0xCC4D` devices via libusb |
| `get_next_device`  | `stub` | returns a single hard-coded `DeviceInfo` for Openport 2.0 |
| `logical_connect`  | `none` | |
| `logical_disconnect` | `none` | |
| `select`           | `none` | |
| `queue_msgs`       | `hw`   | forwards to `write_msgs` with timeout=0 |

## `PassThruIoctl` IDs

| ID | Name | Status | Notes |
|---|---|---|---|
| 0x01 | `GET_CONFIG`           | `hw`   | reads from the per-channel config cache |
| 0x02 | `SET_CONFIG`           | `hw`   | writes every param to the per-channel cache; forwards supported firmware-backed params to Tactrix as `ats<ch> <param> <value>` |
| 0x03 | `READ_VBATT`           | `hw`   | `atr 16` → `arr 16 <millivolts>` |
| 0x04 | `FIVE_BAUD_INIT`       | `none` | Tactrix wire command for 5-baud init is not publicly documented |
| 0x05 | `FAST_INIT`            | `hw`   | accepts null/empty input (Honda PGM-FI style); re-applies supported cached SET_CONFIG params immediately before issuing `aty` so the wakeup pulse always runs with the user's timing |
| 0x07 | `CLEAR_TX_BUFFER`      | `hw`   | no-op (Tactrix has no host-side TX queue) |
| 0x08 | `CLEAR_RX_BUFFER`      | `hw`   | clears local `rx_buf` and best-effort drains the bulk-IN pipe |
| 0x09 | `CLEAR_PERIODIC_MSGS`  | `hw`   | no-op (no periodic msgs implemented) |
| 0x0A | `CLEAR_MSG_FILTERS`    | `hw`   | clears local host-side filter list only |
| any other | (unhandled)       | `none` | returns `NotSupported`; the unknown id is recorded in `last_error` |

## Protocols

| ProtocolID | Name | Status | Tested on |
|---|---|---|---|
| 3 | ISO 9141   | `hw`   | Honda Keihin K-line (PGM-FI), 10400 baud, custom 70 ms / 200 ms init via `ats` TIDLE/TINIL |
| 4 | ISO 14230  | `stub` | wire path identical to ISO 9141; no hardware test on KWP-2000 yet |
| 5 | CAN        | `hw`   | D-PDU raw CAN diagnostic session with Mercedes IC204 identification; J2534 `LOOPBACK=1` enables Tactrix CAN wire flag `0x40` for matching filters/writes |
| 6 | ISO 15765  | `hw`   | Honda Keihin CAN UDS — round-trip + 2 MB flash, single- and multi-frame ISO-TP, 29-bit CAN IDs, `FLOW_CONTROL_FILTER` via `PassThruStartMsgFilter` |
| 1 | J1850 VPW  | `none` | not exposed by the parser (`PROTO_*` byte set is `0x33..=0x36`) |
| 2 | J1850 PWM  | `none` | (as above) |

## Tactrix wire commands (TX, host → device)

| Command | Format | Status | Used by |
|---|---|---|---|
| `ati`  | `ati\r\n`                                    | `hw` | `open` (identify) |
| `ata`  | `ata\r\n`                                    | `hw` | `open` (attach) |
| `ato`  | `ato<ch> <flags> <baud> 0\r\n`               | `hw` | `connect` |
| `atc`  | `atc<ch>\r\n`                                | `hw` | `disconnect` |
| `atz`  | `atz\r\n`                                    | `hw` | `close` |
| `atf`  | `atf<ch> <type> <txflags> <data_size>\r\n<mask><pattern>[<flow>]` | `hw` | `start_msg_filter` |
| `att`  | `att<ch> <len> <txflags>\r\n<bytes>`         | `hw` | `write_msgs` |
| `ats`  | `ats<ch> <param> <value>\r\n`                | `hw` | `SET_CONFIG` (and FAST_INIT replay) |
| `aty`  | `aty<ch> <len> 0\r\n<bytes>`                 | `hw` | `FAST_INIT` |
| `atr`  | `atr <pin>\r\n`                              | `hw` | `READ_VBATT` (pin 16) |
| `atl`  | `atl<ch>\r\n`                                | `none` | seen in official-DLL capture; purpose unconfirmed — not yet emitted |
| `atk`  | `atk<ch> <filter_id>\r\n`                    | `none` | per-filter kill; not emitted (`stop_msg_filter` returns NotSupported) |

## Tactrix wire frames (RX, device → host)

| Discriminator | Variant | Status | Notes |
|---|---|---|---|
| `aro`             | `Ack { channel }`                       | `hw` / `unit` | ack for most commands; channel is present in some firmware variants |
| `ari`             | `Identify { info }`                     | `hw` / `unit` | reply to `ati` |
| `are`             | `Error { info }`                        | `hw` / `unit` | non-fatal at the parser layer; `wait_for_*` helpers surface as `DeviceError` |
| `arf`             | `FilterAck { id }`                      | `hw` / `unit` | reply to `atf` |
| `ary`             | `FastInitAck { channel, len }`          | `hw` / `unit` | reply to `aty`; raw `len` bytes follow on the bulk-IN pipe |
| `arr`             | `AnalogReading { pin, millivolts }`     | `hw` / `unit` | reply to `atr` |
| `ar3` `ar4` `ar5` `ar6` | `Data { protocol_byte, kind, ts, payload }` | `hw` / `unit` | binary data frames; 4-byte big-endian timestamp on CAN, `NormalStart`/`RxEnd` carry timestamps on K-line too |

### `PacketKind` byte classification

The kind byte's low nibble holds J2534 RxStatus flags (`0x02 = START_OF_MESSAGE`, `0x08 = TX_DONE-status`); only the upper nibble (plus `0x04 = RX_BREAK`) identifies the kind.  The classifier strips those status bits before matching — `0x42` is `RxEnd`, `0x12` is `TxDone`, etc.

| Kind | Mnemonic | Used by |
|---|---|---|
| `0x00` | `Normal`          | actual user-data RX frame |
| `0x10` | `TxDone`          | TX confirmation (skipped during reads) |
| `0x20` | `TxLoopback`      | echo of a transmitted frame (skipped unless loopback is enabled) |
| `0x40` | `RxEnd`           | end-of-message marker; carries Tactrix timestamp on K-line, payload on CAN |
| `0x44` | `RxEndExtended`   | RxEnd with `RX_BREAK` |
| `0x60` | `LoopbackEnd`     | end of a loopback message |
| `0x80` | `NormalStart`     | start-of-message marker (Tactrix timestamp on K-line, multi-frame ISO-TP on CAN) |
| `0xA0` | `TxLoopbackStart` | start of a loopback message |

## Tests

Unit tests live in [`protocol.rs`](protocol.rs) and the Tactrix module.  Run with:

```powershell
cargo test -p j2534-core --features device-tactrix --target x86_64-pc-windows-msvc
```

| Test | What it covers |
|---|---|
| `parses_simple_ack` | `aro\r\n` |
| `parses_ack_with_channel` | `aro<digit>\r\n` |
| `parses_identify` | `ari <info>\r\n` |
| `parses_error_frame` / `parses_error_with_info` | `are` / `are <info>` |
| `parses_fast_init_ack` | `ary<channel> <len>\r\n` |
| `parses_analog_reading` | `arr <pin> <mv>\r\n` |
| `parses_k_line_norm_msg_without_timestamp` | K-line `Normal` payload layout |
| `parses_k_line_rx_end_no_payload` | K-line `RxEnd` with zero-length data |
| `parses_can_norm_msg_with_timestamp` | CAN big-endian 4-byte timestamp parsing |
| `need_more_data_when_incomplete` | parser blocking conditions |
| `bad_start_marker` / `unknown_discriminator` | error paths |
| `invalid_len_too_short` / `can_requires_len_at_least_5` | length validation |
| `multiple_frames_back_to_back` | streaming parser advances correctly |
| `pkt_kind_from_byte_matches_known_constants` | canonical kind mapping |
| `pkt_kind_strips_start_of_message_and_tx_done_status_bits` | `0x42`/`0x12`/`0x18` normalize to `RxEnd`/`TxDone`; `0x44` and `0x46` stay `RxEndExtended` |
| `iso15765_always_uses_can_wire_flags` | ISO15765 channels always use Tactrix CAN wire flag `0x40` |
| `raw_can_uses_can_wire_flags_only_when_loopback_enabled` | raw CAN channels use `0x40` only when cached J2534 `LOOPBACK=1` |
| `non_can_protocols_do_not_use_can_wire_flags` | K-line protocols do not inherit CAN wire-flag behavior |

No automated integration tests against real hardware exist.  Items marked `hw` in the tables above have been verified manually against an Openport 2.0 driving a 2007 Honda CBR1000RR ECM (Keihin) — both K-line PGM-FI and CAN/ISO15765/UDS, including a 2 MB flash write end-to-end.

## Known gaps

- 5-baud init (`PassThruIoctl FIVE_BAUD_INIT`) — Tactrix wire command not publicly known.
- `stop_msg_filter` — no per-filter remove command exposed by the parser; `atk` would be the candidate but is unverified.
- ISO 14230 (KWP-2000) — code path exists but has not been exercised on hardware.
- v5.00 logical channels / `select` — return `NotSupported`.
- `set_programming_voltage` — Openport 2.0 has no hardware support.
