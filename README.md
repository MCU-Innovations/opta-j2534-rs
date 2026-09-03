# opta-j2534-rs

A Rust implementation of the SAE J2534 Pass-Thru DLL interface, targeting custom and reverse-engineered automotive diagnostic hardware.

## What is J2534?

SAE J2534 is a standard that defines a Windows DLL interface used by OEM and aftermarket diagnostic software to talk to vehicle ECUs.  The software calls into the DLL using a standardized API, and the DLL translates those calls to whatever hardware is physically connected.  This lets a single scan tool work with many different pass-thru devices just by swapping the DLL registered in the Windows registry.

Two versions of the spec are in common use:

| Version | Functions | Key differences |
|---------|-----------|-----------------|
| 04.04 (Dec 2004) | 14 | Inline message buffer, `PassThruWriteMsgs`, `PinNumber` for voltage |
| 05.00 (Jan 2022) | 20 | Pointer-based message buffer, `MsgHandle`, `RESOURCE_STRUCT`, logical channels |

## Design

The project is a Cargo workspace with four crates:

```
opta-j2534-rs/
  j2534-core/   shared abstraction layer (Device trait, transports, device impls)
  j2534-0404/   v04.04 DLL shim  →  delegates to j2534-core
  j2534-0500/   v05.00 DLL shim  →  delegates to j2534-core
  xtask/        build tool  →  compiles and names DLL output per device
```

### Layers

```
┌──────────────────────────────────────┐
│   j2534_0404_<device>.dll            │  C ABI, loaded by diagnostic software
│   (extern "system" fn PassThru*)     │
└──────────────┬───────────────────────┘
               │ delegates to
┌──────────────▼───────────────────────┐
│   Device trait  (j2534-core)         │  version-agnostic Rust API
│   open / connect / read_msgs / …     │
└──────────────┬───────────────────────┘
               │ implemented by
┌──────────────▼───────────────────────┐
│   Device implementations             │  one per target device
│   devices/seeedstudio.rs             │  → serial transport (USB virtual COM)
│   devices/ftdikline.rs               │  → serial transport (FTDI USB-UART)
│   devices/nucleo_f446re.rs          │  → USB bulk transport
│   devices/tactrix/                   │  → USB bulk (libusb-1.0)
│   devices/loopback.rs                │  → in-process echo (no hardware)
└──────────────┬───────────────────────┘
               │ uses (where applicable)
┌──────────────▼───────────────────────┐
│   Transport trait  (j2534-core)      │  raw byte I/O: write_all / read / flush
│   backends/serial.rs                 │  UART / virtual COM via serialport crate
│   backends/usb_bulk.rs               │  USB bulk endpoints via rusb
│   backends/tcp.rs                    │  TCP socket via std::net::TcpStream
└──────────────────────────────────────┘
```

### Device vs transport

**Feature flags select the target device, not the transport.**  The transport is an implementation detail chosen by the device driver.

For example, `--features device-seeedstudio` compiles in the Seeed Studio CAN analyzer driver, which internally uses a serial transport.  `--features device-nucleo-f446re` compiles in the ST Nucleo-F446RE board driver, which internally uses USB bulk.  Callers never choose the transport directly.

This makes it straightforward to add support for new hardware: create a file under `devices/`, implement the `Device` trait, wire up whichever transport(s) the hardware uses, and add a feature flag.  The optional dependencies (`rusb`, `serialport`) are pulled in automatically by the device that needs them via internal transport markers in `j2534-core/Cargo.toml`.

### The `Device` trait

`Device` is the single interface that all hardware implementations must satisfy.  It covers the full J2534 v05.00 surface; v04.04-only devices return `DeviceError::NotSupported` for the six v05.00-only methods, which have default implementations in the trait.

### API shim crates

`j2534-0404` and `j2534-0500` are thin `cdylib` crates.  They export the C ABI functions required by each spec version, convert between the C structs and the Rust types in `j2534-core`, and delegate all logic to a `Device` implementation held in a global `OnceLock<Mutex<Box<dyn Device>>>`.

Both shims are kept intentionally thin.  All protocol logic lives in `j2534-core`.

## Supported devices

| Feature flag | Device | Transport | Protocols | Status |
|---|---|---|---|---|
| `device-tactrix` | Tactrix Openport 2.0 | USB bulk (libusb-1.0, cross-platform) | ISO9141, ISO14230, CAN, ISO15765 | Working — Honda K-line, Honda CAN UDS, and D-PDU raw CAN sessions verified ([details](j2534-core/src/devices/tactrix/README.md)) |
| `device-seeedstudio` | Seeed Studio USB-CAN Analyzer (and clones) | Serial / USB CDC | CAN (raw) | Working |
| `device-ftdi-kline` | Generic FTDI USB-UART → K-line | Serial via `libftd2xx` | ISO9141, ISO14230 | Stub — opens the FTDI device, no protocol logic yet |
| `device-nucleo-f446re` | ST Nucleo-F446RE dev board (STM32F446RE) | USB bulk (rusb) | CAN (planned) | `open()` only |
| `device-loopback` | In-process loopback | None | All (echo) | Working |

### Tactrix Openport 2.0

Tactrix's reverse-engineered USB bulk wire protocol (ASCII `ati`/`ata`/`ato`
control + binary `'a' 'r' <proto> <len> <kind> [<ts>] <data>` frames, with
`aty`/`ary` for K-line fast init, `atr`/`arr` for battery voltage, and
`ats` for runtime K-line timing config).

The frame parser and core wire protocol are ported from the
[`tuneforge`](https://github.com/firefighter-19/tuneforge/tree/master/crates/tuneforge-io/src/tactrix)
project by [**firefighter-19**](https://github.com/firefighter-19), which
in turn draws on [**dschultzca**'s open-source C driver](https://github.com/dschultzca/j2534) —
the original libusb-based Tactrix reference used by RomRaider on
non-Windows platforms.  The custom-timing K-line wakeup (Honda PGM-FI's
70 ms / 130 ms pattern), `READ_VBATT`, and the post-power-cycle
SET_CONFIG re-apply behaviour were recovered from a USB capture against
the stock Tactrix DLL.

Bulk I/O uses **libusb-1.0** via the `rusb` crate, which is cross-platform:
on Linux/macOS it talks straight to the kernel USB stack; on Windows it
routes through whichever libusb-compatible kernel driver is bound to the
device (`WinUSB.sys`, `libusbK.sys`, `libusb0.sys`, or UsbDk).

Verified workflows:
- **Honda Keihin K-line (PGM-FI)** — full read session including custom-timing fast init, baud-rate switch sequence, and post-power-cycle re-init.
- **Honda Keihin CAN UDS** — 2 MB ECU flash end-to-end (single-frame + multi-frame ISO-TP, 29-bit CAN IDs, `FLOW_CONTROL_FILTER`).
- **D-PDU raw CAN diagnostic session** — Mercedes IC204 identification over protocol 5 with J2534 `LOOPBACK=1`.

See [`j2534-core/src/devices/tactrix/README.md`](j2534-core/src/devices/tactrix/README.md)
for a detailed implementation-status matrix (J2534 method coverage,
ioctl IDs, wire commands, and the unit-test inventory).

**Windows driver caveat:** Tactrix's stock Windows driver is the
proprietary `openport.sys`, which neither libusb nor any third-party tool
can talk through.  Use Zadig / libwdi (or a custom INF) to rebind the
device to `WinUSB.sys`, `libusbK`, or `libusb-win32` before this DLL can
claim it.  No rebinding needed on Linux/macOS.

### Seeed Studio USB-CAN Analyzer

Cheap (~$3) USB CAN analyzers sold under many brand names.  They appear as a USB virtual COM port and communicate at 2 Mbit/s using a simple binary framing protocol.

Supported CAN bit rates: 1M, 800K, 500K, 400K, 250K, 200K, 125K, 100K, 50K, 20K, 10K, 5K

**Protocol ID 0x05 (raw CAN) only.**  ISO 15765 (CAN TP) is not supported by the hardware.  A software ISO-TP layer will be added later and will sit above this driver.

Message filtering is implemented in software — up to 8 simultaneous PASS or BLOCK filters per channel.

## Building

### Prerequisites

- Rust toolchain via [rustup](https://rustup.rs)
- 32-bit MSVC target (required, see below): `rustup target add i686-pc-windows-msvc`
- For `device-nucleo-f446re` and `device-tactrix`: a working libusb installation, or let `rusb` build its bundled vendored copy (`--features rusb-vendored`)
- **Windows + any libusb-backed device** (`device-tactrix`, `device-nucleo-f446re`): the device must be bound to a libusb-compatible kernel driver — `WinUSB.sys`, `libusbK.sys`, `libusb0.sys`, or UsbDk. The standard tool for doing this is [Zadig](https://zadig.akeo.ie/) — install it, plug in the device, pick the matching USB interface, and switch the driver to **WinUSB**. On Linux/macOS no rebinding is needed.
- For `device-ftdi-kline`: FTDI's D2XX driver (`libftd2xx`); on Windows that's the standard FTDI VCP/D2XX install
- For cross-compiling to Linux (`x86_64-unknown-linux-gnu`, `aarch64-unknown-linux-gnu`, `armv7-unknown-linux-gnueabihf`): install [`cross`](https://github.com/cross-rs/cross) (`cargo install cross`). CI uses cross for all Linux builds — see [Linux builds](#linux-builds) below.

### Default target: 32-bit Windows

`.cargo/config.toml` sets `i686-pc-windows-msvc` as the default build target for the workspace.  This is the spec-compliant target — the J2534 standard requires a 32-bit DLL so that the stdcall (`WINAPI`) calling convention is correct.  The `extern "system"` annotation in Rust maps to stdcall automatically on 32-bit Windows.

Install the target once before building:

```powershell
rustup target add i686-pc-windows-msvc
```

For development or testing on a 64-bit host without needing a spec-compliant DLL, pass the host target explicitly:

```powershell
cargo build --target x86_64-pc-windows-msvc -p j2534-0404 --features device-seeedstudio
```

### Linux builds

The same `j2534-0404` cdylib also builds as a Linux `.so`.  J2534 is a Windows-side standard, but the shim's C ABI is identical on every platform (all integer fields are 32-bit, regardless of `unsigned long` size), so a Linux host that knows how to `dlopen` the library and call the `PassThru*` functions can use it directly.

Linux artifacts are named with the target triple, e.g. `opta_j2534_0404_tactrix-x86_64-unknown-linux-gnu.so`.  The `-gnu` suffix indicates glibc; `-musl` (not currently built) would indicate statically-linked musl libc.

**Minimum glibc: 2.31** — the prebuilt `.so` artifacts shipped from CI are built inside the `cross` Ubuntu 20.04 containers.  Concretely that covers:

| Distro family | Minimum version | glibc |
|---|---|---|
| Debian | 11 (Bullseye) | 2.31 |
| Ubuntu | 20.04 LTS (Focal) | 2.31 |
| RHEL / Rocky / Alma | 9 | 2.34 |
| Fedora | 33+ | 2.32+ |

To build a Linux `.so` locally:

```bash
cargo install cross           # one-time
cross build -p j2534-0404 --release --features device-tactrix,rusb-vendored --target x86_64-unknown-linux-gnu
# output: target/x86_64-unknown-linux-gnu/release/libopta_j2534_0404.so
```

The Rust cdylib output is `libopta_j2534_0404.so` (Unix convention prepends `lib`); CI strips the prefix and adds the device suffix when staging artifacts.  `cargo xtask build --device <name> --target x86_64-unknown-linux-gnu` does the same renaming locally.

### Packaging Linux install assets

The Linux release package includes the built shared library, a TOML device discovery manifest, and an install helper script that installs files into the new `/usr/share/passthru/{api}/devices` and `/usr/lib/passthru/{api}` locations.

```bash
cargo xtask build --device tactrix --api 0404 --release --target x86_64-unknown-linux-gnu
cargo xtask linux-package --device tactrix --api 0404 --release --target x86_64-unknown-linux-gnu --output artifact
```

A generated artifact will include:
- `opta_j2534_0404_tactrix.so`
- `opta_j2534_0404_tactrix.toml`
- `install-opta-j2534-0404-tactrix.sh`

### Using the build tool (recommended)

The workspace includes an `xtask` build tool that compiles the DLL and names the output file after the target device.  Use it via the `cargo xtask` alias:

```powershell
# Debug build (32-bit) — output: target\i686-pc-windows-msvc\debug\j2534_0404_seeedstudio.dll
cargo xtask build --device seeedstudio

# Release build
cargo xtask build --device seeedstudio --release

# v05.00 API
cargo xtask build --device seeedstudio --api 0500 --release

# Loopback (no hardware required)
cargo xtask build --device loopback
```

Output is always `target\i686-pc-windows-msvc\<profile>\j2534_<api>_<device>.dll`.

```powershell
# Full option reference
cargo xtask build --device <name> [--api 0404|0500] [--release] [--target <triple>]
```

### Installing

On Windows, `cargo xtask install` registers the DLL so diagnostic software can find it. It must be run from an **elevated (Administrator) terminal**.

```powershell
# Register the debug DLL (quick iteration during development)
cargo xtask install --device seeedstudio

# Register the release DLL
cargo xtask install --device seeedstudio --release
```

On Linux, `cargo xtask install` installs the built `.so` and generates the TOML discovery manifest into the spec-defined paths under `/usr/lib/passthru/{api}` and `/usr/share/passthru/{api}/devices`.

```bash
cargo xtask install --device tactrix --api 0404 --release --target x86_64-unknown-linux-gnu
```

```powershell
# Generate a .reg file instead of writing to the registry
cargo xtask regfile --device seeedstudio --release

# Install from a Windows artifact
Run `install-j2534-0404-tactrix.ps1` from the extracted artifact folder to copy the DLL into the official Program Files location and import the generated `.reg` file.

# Override the registry subkey name or display name
cargo xtask install --device seeedstudio --key MySeeed --name "My CAN Adapter"

# Remove the registry entry
cargo xtask uninstall --device seeedstudio
```

The entry is written to `HKLM\SOFTWARE\WOW6432Node\PassThruSupport.04.04\<key>`
(via `KEY_WOW64_32KEY`) so 32-bit diagnostic software finds it automatically.

The DLL is installed into a stable Program Files location under `opta-j2534-rs`.
For 32-bit builds that means `%ProgramFiles(x86)%\opta-j2534-rs\i686\...`, and for 64-bit builds `%ProgramFiles%\opta-j2534-rs\x86_64\...`.

### Direct cargo build

You can still use `cargo build` directly; the output will have the generic name (`j2534_0404.dll`).

```powershell
cargo build -p j2534-0404 --features device-seeedstudio
cargo build -p j2534-0404 --features device-nucleo-f446re --release
cargo build -p j2534-0404 --features device-loopback
```

Diagnostic logging is disabled by default because it can contain raw vehicle
traffic, including security-access exchanges. For a local diagnostic build
only, explicitly add the `diagnostic-logging` feature. Do not distribute builds
created with that feature.

### 32-bit stdcall decoration note

On 32-bit Windows the MSVC linker decorates stdcall exports as `_PassThruOpen@8` rather than `PassThruOpen`.  A `.def` file is needed to strip the decoration so the DLL loader finds the plain names expected by J2534 clients.  This is not yet wired up — the DLL exports will need a `VENDOR32.DEF` before being registered with real diagnostic software.

### Diagnostic logging

The v04.04 shim mirrors every `PassThru*` entry/exit and every Tactrix wire-level TX/RX through two channels:

- `OutputDebugStringW` — viewable in [DebugView](https://learn.microsoft.com/en-us/sysinternals/downloads/debugview) with *Capture > Global Win32* enabled.
- A flat-file mirror at `%TEMP%\j2534-0404.log` (append-only).  Open in Notepad / `Get-Content -Wait` to tail in real time.

When something goes wrong, the log shows the exact wire bytes both directions and the parsed frame kinds — much more useful than the J2534 error code surfaced to the host application.  Trace output is currently always-on; gating it behind an env var is on the to-do list if it ever becomes a perf concern.

## Adding a new device

1. Create `j2534-core/src/devices/my_device.rs` (or a `my_device/` directory if you need helper modules) and implement the `Device` trait.
2. Choose how the device talks to the world:
   - UART / USB CDC → `backends::serial::SerialTransport`
   - USB bulk via the `Transport` trait → `backends::usb_bulk::UsbBulkTransport`
   - USB bulk with per-call timeouts → use `rusb` directly inside the device module (like [`devices/tactrix/io.rs`](j2534-core/src/devices/tactrix/io.rs))
   - TCP socket → `backends::tcp::TcpTransport`
   - No hardware → implement `Device` directly (like `devices/loopback.rs`)
3. Add a feature flag in `j2534-core/Cargo.toml`, pulling in the appropriate internal transport marker:
   ```toml
   device-my-device = ["_transport-serial"]            # serial
   device-my-device = ["dep:rusb", "_transport-usb"]   # USB bulk
   ```
4. Register the module in `j2534-core/src/devices/mod.rs`:
   ```rust
   #[cfg(feature = "device-my-device")]
   pub mod my_device;
   ```
5. Forward the feature in both shim crates (`j2534-0404/Cargo.toml`, `j2534-0500/Cargo.toml`):
   ```toml
   device-my-device = ["j2534-core/device-my-device"]
   ```
6. Add a branch to `make_device()` in [`j2534-0404/src/lib.rs`](j2534-0404/src/lib.rs) that constructs your device.
7. Add an entry to `device_meta()` in [`xtask/src/main.rs`](xtask/src/main.rs) so the build tool knows your registry name, vendor, and supported-protocols bitmask.

The new device is then available via `cargo xtask build --device my-device`.

## Windows registry

To register the DLL so diagnostic software can find it, create the following registry keys.  Use the device-named DLL produced by `cargo xtask build`.

**v04.04:**
```
HKLM\Software\PassThruSupport.04.04\<YourDeviceName>
  Name               = REG_SZ    "Seeed USB-CAN J2534"
  FunctionLibrary    = REG_SZ    "C:\path\to\j2534_0404_seeedstudio.dll"
  ProtocolsSupported = REG_DWORD  0x010  (CAN = bit 4, per SAE J2534-1:2004 §3.5)
```

**v05.00:**
```
HKLM\Software\PassThruSupport.05.00\<YourDeviceName>
  (same structure)
```

On 64-bit Windows the `xtask install` command writes to `WOW6432Node` automatically
via `KEY_WOW64_32KEY` so 32-bit diagnostic software finds the 32-bit DLL without
any extra steps.

On 64-bit Windows, 32-bit diagnostic software reads from `HKLM\Software\WOW6432Node\PassThruSupport.*` automatically via registry redirection — register the 32-bit DLL there.

## Project status

| Component | Status |
|-----------|--------|
| v04.04 API shim | Working — all 14 functions delegate to the `Device` trait; verbose `OutputDebugStringW` + `%TEMP%\j2534-0404.log` tracing |
| v05.00 API shim | Skeleton — all 20 functions exported, but most return canned errors; not yet wired to the `Device` trait |
| `Device` trait | Complete |
| `Transport` trait | Complete |
| Tactrix Openport 2.0 | Working — Honda K-line PGM-FI, Honda CAN UDS including 2 MB flash, and D-PDU raw CAN identification verified; see [tactrix README](j2534-core/src/devices/tactrix/README.md) |
| Seeed Studio CAN analyzer | Working — raw CAN, software filters |
| FTDI K-line adapter | Stub — `open()` and feature plumbing only; protocol layer unimplemented |
| OPTA board (STM32G474) | `open()` connects via USB; channel ops stubbed pending firmware framing protocol |
| Loopback device | Functional |
| TCP transport | Complete |
| Serial transport | Complete |
| USB bulk transport | Complete |
| Software ISO-TP layer | Not yet implemented |
| 32-bit DEF file | Not yet implemented |
