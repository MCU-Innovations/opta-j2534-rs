//! SAE J2534-1 04.04 (DEC2004) Pass-Thru DLL.
//!
//! Exports all 14 API functions.  All logic is delegated to a [`Device`]
//! implementation selected at compile time by a `device-*` feature flag.
//!
//! Build targets:
//!   32-bit (spec-compliant): i686-pc-windows-msvc  (WINAPI = stdcall)
//!   64-bit (dev/testing):    x86_64-pc-windows-msvc
//!
//! DEF file ordinals: @1 PassThruOpen … @14 PassThruIoctl  (Figure 48)

#![allow(
    non_snake_case,
    non_camel_case_types,
    dead_code,
    clippy::not_unsafe_ptr_arg_deref
)]

pub mod consts;
pub mod types;

use std::ffi::{c_char, c_void};
use std::sync::{LazyLock, Mutex};

use consts::*;
use types::*;

use j2534_core::device::Device;
use j2534_core::error::{DeviceError, TransportError};
use j2534_core::types::{Filter, IoctlData, Msg, ProgrammingTarget};

// ── Debug logging ─────────────────────────────────────────────────────────────

#[cfg(windows)]
fn dbg(msg: &str) {
    use std::os::windows::ffi::OsStrExt;
    let wide: Vec<u16> = std::ffi::OsStr::new(msg)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    unsafe {
        windows_sys::Win32::System::Diagnostics::Debug::OutputDebugStringW(wide.as_ptr());
    }

    // Mirror to a file so callers can diagnose without DebugView.  The path
    // is `%TEMP%\j2534-0404.log`; opens are append, errors silently ignored.
    if let Ok(temp) = std::env::var("TEMP") {
        let path = format!(r"{temp}\j2534-0404.log");
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
        {
            use std::io::Write;
            let _ = writeln!(f, "{msg}");
        }
    }
}

#[cfg(not(windows))]
fn dbg(msg: &str) {
    // On Linux/macOS there's no OutputDebugString equivalent that diagnostic
    // hosts watch — append to a temp log file and stderr.  Errors silently ignored.
    let path = std::env::var("TMPDIR").unwrap_or_else(|_| "/tmp".to_owned());
    if let Ok(mut f) = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(format!("{path}/j2534-0404.log"))
    {
        use std::io::Write;
        let _ = writeln!(f, "{msg}");
    }
    eprintln!("{msg}");
}

// ── Global device state ───────────────────────────────────────────────────────

static DEVICE: LazyLock<Mutex<Option<Box<dyn Device>>>> = LazyLock::new(|| Mutex::new(None));

static LAST_ERROR: LazyLock<Mutex<String>> = LazyLock::new(|| Mutex::new(String::new()));

// ── Device factory ────────────────────────────────────────────────────────────

#[allow(unreachable_code)]
fn make_device() -> Box<dyn Device> {
    #[cfg(feature = "device-seeedstudio")]
    {
        return Box::new(j2534_core::devices::seeedstudio::SeeedDevice::new().with_fixed_frames());
    }
    #[cfg(feature = "device-nucleo-f446re")]
    {
        return Box::new(j2534_core::devices::nucleo_f446re::NucleoF446reDevice::new());
    }
    #[cfg(feature = "device-loopback")]
    {
        return Box::new(j2534_core::devices::loopback::LoopbackDevice::new());
    }
    #[cfg(feature = "device-ftdi-kline")]
    {
        return Box::new(j2534_core::devices::ftdikline::FtdiKlineDevice::new());
    }
    #[cfg(feature = "device-tactrix")]
    {
        return Box::new(j2534_core::devices::tactrix::TactrixDevice::new());
    }
    panic!("no device feature enabled — build with --features device-<name>");
}

// ── Error handling ────────────────────────────────────────────────────────────

fn map_err(e: DeviceError) -> i32 {
    let code = match &e {
        DeviceError::NotConnected => ERR_DEVICE_NOT_CONNECTED,
        DeviceError::NotOpen => ERR_DEVICE_NOT_CONNECTED,
        DeviceError::InvalidDeviceId => ERR_INVALID_DEVICE_ID,
        DeviceError::InvalidChannelId => ERR_INVALID_CHANNEL_ID,
        DeviceError::NotSupported => ERR_NOT_SUPPORTED,
        DeviceError::NullParameter => ERR_NULL_PARAMETER,
        DeviceError::InvalidProtocolId => ERR_INVALID_PROTOCOL_ID,
        DeviceError::InvalidParam { .. } => ERR_INVALID_IOCTL_VALUE,
        DeviceError::ExceededLimit => ERR_EXCEEDED_LIMIT,
        DeviceError::BufferEmpty => ERR_BUFFER_EMPTY,
        DeviceError::BufferFull => ERR_BUFFER_FULL,
        DeviceError::Transport(e) => match e {
            TransportError::Timeout => ERR_TIMEOUT,
            _ => ERR_DEVICE_NOT_CONNECTED,
        },
        DeviceError::Internal(_) => ERR_FAILED,
    };
    if let Ok(mut s) = LAST_ERROR.lock() {
        *s = e.to_string();
    }
    code
}

// ── Type conversions ──────────────────────────────────────────────────────────

unsafe fn msg_from_c(c: *const PASSTHRU_MSG) -> Msg {
    let c = unsafe { &*c };
    let n = (c.DataSize as usize).min(4128);
    Msg {
        protocol_id: c.ProtocolID,
        msg_handle: 0,
        rx_status: c.RxStatus,
        tx_flags: c.TxFlags,
        timestamp: c.Timestamp,
        extra_data_index: c.ExtraDataIndex,
        data: c.Data[..n].to_vec(),
    }
}

unsafe fn msg_to_c(msg: &Msg, out: *mut PASSTHRU_MSG) {
    let out = unsafe { &mut *out };
    let n = msg.data.len().min(4128);
    out.ProtocolID = msg.protocol_id;
    out.RxStatus = msg.rx_status;
    out.TxFlags = msg.tx_flags;
    out.Timestamp = msg.timestamp;
    out.DataSize = n as u32;
    out.ExtraDataIndex = msg.extra_data_index;
    out.Data[..n].copy_from_slice(&msg.data[..n]);
}

unsafe fn write_cstr(dst: *mut c_char, src: &str) {
    let bytes = src.as_bytes();
    let n = bytes.len().min(79);
    unsafe {
        for (i, &b) in bytes[..n].iter().enumerate() {
            *dst.add(i) = b as c_char;
        }
        *dst.add(n) = 0;
    }
}

// ── Exported API ──────────────────────────────────────────────────────────────

/// Establishes a connection and initializes the pass-thru device.  §7.2.1
#[unsafe(no_mangle)]
pub extern "system" fn PassThruOpen(pName: *mut c_void, pDeviceID: *mut u32) -> i32 {
    let _ = pName;
    if pDeviceID.is_null() {
        return ERR_NULL_PARAMETER;
    }
    // catch_unwind guards the extern "system" boundary against any panic
    // from device construction / open — a panic across the FFI boundary
    // aborts the host process under MSVC.
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let Ok(mut guard) = DEVICE.lock() else {
            return Err(DeviceError::Internal("DEVICE mutex poisoned".into()));
        };
        if guard.is_some() {
            return Err(DeviceError::Internal("device already open".into()));
        }
        let mut dev = make_device();
        match dev.open(None) {
            Ok(id) => {
                *guard = Some(dev);
                Ok(id)
            }
            Err(e) => Err(e),
        }
    }));
    match result {
        Ok(Ok(id)) => {
            dbg(&format!("[j2534] PassThruOpen OK id={id}"));
            unsafe {
                *pDeviceID = id;
            }
            STATUS_NOERROR
        }
        Ok(Err(DeviceError::Internal(s))) if s == "device already open" => {
            dbg("[j2534] PassThruOpen ERR device already open");
            ERR_DEVICE_IN_USE
        }
        Ok(Err(e)) => {
            dbg(&format!("[j2534] PassThruOpen ERR {e}"));
            map_err(e)
        }
        Err(panic) => {
            let msg = panic_msg(&panic);
            dbg(&format!("[j2534] PassThruOpen PANIC {msg}"));
            if let Ok(mut s) = LAST_ERROR.lock() {
                *s = format!("panic: {msg}");
            }
            ERR_FAILED
        }
    }
}

fn panic_msg(p: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = p.downcast_ref::<&'static str>() {
        return (*s).to_owned();
    }
    if let Some(s) = p.downcast_ref::<String>() {
        return s.clone();
    }
    "unknown panic payload".into()
}

/// Closes the connection to the pass-thru device.  §7.2.2
#[unsafe(no_mangle)]
pub extern "system" fn PassThruClose(DeviceID: u32) -> i32 {
    let result = {
        let Ok(mut guard) = DEVICE.lock() else {
            return ERR_FAILED;
        };
        match guard.as_mut() {
            None => Err(DeviceError::NotConnected),
            Some(dev) => match dev.close(DeviceID) {
                Ok(()) => {
                    *guard = None;
                    Ok(())
                }
                Err(e) => Err(e),
            },
        }
    };
    match result {
        Ok(()) => {
            dbg(&format!("[j2534] PassThruClose OK id={DeviceID}"));
            STATUS_NOERROR
        }
        Err(e) => {
            dbg(&format!("[j2534] PassThruClose ERR id={DeviceID} {e}"));
            map_err(e)
        }
    }
}

/// Opens a protocol channel on the device.  §7.2.3
#[unsafe(no_mangle)]
pub extern "system" fn PassThruConnect(
    DeviceID: u32,
    ProtocolID: u32,
    Flags: u32,
    BaudRate: u32,
    pChannelID: *mut u32,
) -> i32 {
    if pChannelID.is_null() {
        return ERR_NULL_PARAMETER;
    }
    let result = {
        let Ok(mut guard) = DEVICE.lock() else {
            return ERR_FAILED;
        };
        match guard.as_mut() {
            None => Err(DeviceError::NotConnected),
            Some(dev) => dev.connect(DeviceID, ProtocolID, Flags, BaudRate),
        }
    };
    match result {
        Ok(id) => {
            dbg(&format!(
                "[j2534] PassThruConnect OK proto={ProtocolID} flags={Flags:#x} baud={BaudRate} ch={id}"
            ));
            unsafe {
                *pChannelID = id;
            }
            STATUS_NOERROR
        }
        Err(e) => {
            dbg(&format!(
                "[j2534] PassThruConnect ERR proto={ProtocolID} flags={Flags:#x} baud={BaudRate} {e}"
            ));
            map_err(e)
        }
    }
}

/// Closes a protocol channel.  §7.2.4
#[unsafe(no_mangle)]
pub extern "system" fn PassThruDisconnect(ChannelID: u32) -> i32 {
    let result = {
        let Ok(mut guard) = DEVICE.lock() else {
            return ERR_FAILED;
        };
        match guard.as_mut() {
            None => Err(DeviceError::NotConnected),
            Some(dev) => dev.disconnect(ChannelID),
        }
    };
    match result {
        Ok(()) => {
            dbg(&format!("[j2534] PassThruDisconnect OK ch={ChannelID}"));
            STATUS_NOERROR
        }
        Err(e) => {
            dbg(&format!(
                "[j2534] PassThruDisconnect ERR ch={ChannelID} {e}"
            ));
            map_err(e)
        }
    }
}

/// Reads messages from the channel receive buffer.  §7.2.5
#[unsafe(no_mangle)]
pub extern "system" fn PassThruReadMsgs(
    ChannelID: u32,
    pMsg: *mut PASSTHRU_MSG,
    pNumMsgs: *mut u32,
    Timeout: u32,
) -> i32 {
    if pMsg.is_null() || pNumMsgs.is_null() {
        return ERR_NULL_PARAMETER;
    }
    let count = unsafe { *pNumMsgs };
    let result = {
        let Ok(mut guard) = DEVICE.lock() else {
            return ERR_FAILED;
        };
        match guard.as_mut() {
            None => Err(DeviceError::NotConnected),
            Some(dev) => dev.read_msgs(ChannelID, count, Timeout),
        }
    };
    match result {
        Err(e) => {
            unsafe {
                *pNumMsgs = 0;
            }
            // Hosts poll an empty queue hundreds of times per second.
            if !matches!(e, DeviceError::BufferEmpty) {
                dbg(&format!(
                    "[j2534] PassThruReadMsgs ERR ch={ChannelID} timeout={Timeout} {e}"
                ));
            }
            map_err(e)
        }
        Ok(msgs) => {
            let n = msgs.len();
            for (i, msg) in msgs.iter().enumerate() {
                unsafe {
                    msg_to_c(msg, pMsg.add(i));
                }
            }
            unsafe {
                *pNumMsgs = n as u32;
            }
            let preview = msgs
                .first()
                .map(|m| {
                    let take = m.data.len().min(16);
                    m.data[..take]
                        .iter()
                        .map(|b| format!("{b:02X}"))
                        .collect::<Vec<_>>()
                        .join(" ")
                })
                .unwrap_or_default();
            dbg(&format!(
                "[j2534] PassThruReadMsgs OK ch={ChannelID} n={n} timeout={Timeout} first=[{preview}]"
            ));
            if n == 0 && Timeout == 0 {
                ERR_BUFFER_EMPTY
            } else {
                STATUS_NOERROR
            }
        }
    }
}

/// Writes messages to the channel.  §7.2.6
#[unsafe(no_mangle)]
pub extern "system" fn PassThruWriteMsgs(
    ChannelID: u32,
    pMsg: *mut PASSTHRU_MSG,
    pNumMsgs: *mut u32,
    Timeout: u32,
) -> i32 {
    if pMsg.is_null() || pNumMsgs.is_null() {
        return ERR_NULL_PARAMETER;
    }
    let count = unsafe { *pNumMsgs } as usize;
    let msgs: Vec<Msg> = (0..count)
        .map(|i| unsafe { msg_from_c(pMsg.add(i)) })
        .collect();
    let preview = msgs
        .first()
        .map(|m| {
            let take = m.data.len().min(24);
            format!(
                "tx_flags={:#x} data=[{}]",
                m.tx_flags,
                m.data[..take]
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(" ")
            )
        })
        .unwrap_or_default();
    let result = {
        let Ok(mut guard) = DEVICE.lock() else {
            return ERR_FAILED;
        };
        match guard.as_mut() {
            None => Err(DeviceError::NotConnected),
            Some(dev) => dev.write_msgs(ChannelID, &msgs, Timeout),
        }
    };
    match result {
        Err(e) => {
            dbg(&format!(
                "[j2534] PassThruWriteMsgs ERR ch={ChannelID} n={count} first=[{preview}] {e}"
            ));
            map_err(e)
        }
        Ok(sent) => {
            dbg(&format!(
                "[j2534] PassThruWriteMsgs OK ch={ChannelID} sent={sent} first=[{preview}]"
            ));
            unsafe {
                *pNumMsgs = sent;
            }
            STATUS_NOERROR
        }
    }
}

/// Queues a message for periodic transmission.  §7.2.7
#[unsafe(no_mangle)]
pub extern "system" fn PassThruStartPeriodicMsg(
    ChannelID: u32,
    pMsg: *const PASSTHRU_MSG,
    pMsgID: *mut u32,
    TimeInterval: u32,
) -> i32 {
    if pMsg.is_null() || pMsgID.is_null() {
        return ERR_NULL_PARAMETER;
    }
    let msg = unsafe { msg_from_c(pMsg) };
    let result = {
        let Ok(mut guard) = DEVICE.lock() else {
            return ERR_FAILED;
        };
        match guard.as_mut() {
            None => Err(DeviceError::NotConnected),
            Some(dev) => dev.start_periodic_msg(ChannelID, &msg, TimeInterval),
        }
    };
    match result {
        Ok(id) => {
            unsafe {
                *pMsgID = id;
            }
            STATUS_NOERROR
        }
        Err(e) => map_err(e),
    }
}

/// Stops a periodic message.  §7.2.8
#[unsafe(no_mangle)]
pub extern "system" fn PassThruStopPeriodicMsg(ChannelID: u32, MsgID: u32) -> i32 {
    let result = {
        let Ok(mut guard) = DEVICE.lock() else {
            return ERR_FAILED;
        };
        match guard.as_mut() {
            None => Err(DeviceError::NotConnected),
            Some(dev) => dev.stop_periodic_msg(ChannelID, MsgID),
        }
    };
    match result {
        Ok(()) => STATUS_NOERROR,
        Err(e) => map_err(e),
    }
}

/// Installs a message filter on a channel.  §7.2.9
#[unsafe(no_mangle)]
pub extern "system" fn PassThruStartMsgFilter(
    ChannelID: u32,
    FilterType: u32,
    pMaskMsg: *const PASSTHRU_MSG,
    pPatternMsg: *const PASSTHRU_MSG,
    pFlowControlMsg: *const PASSTHRU_MSG,
    pFilterID: *mut u32,
) -> i32 {
    if pMaskMsg.is_null() || pPatternMsg.is_null() || pFilterID.is_null() {
        return ERR_NULL_PARAMETER;
    }
    let filter = Filter {
        filter_type: FilterType,
        mask: unsafe { msg_from_c(pMaskMsg) },
        pattern: unsafe { msg_from_c(pPatternMsg) },
        flow_control: if pFlowControlMsg.is_null() {
            None
        } else {
            Some(unsafe { msg_from_c(pFlowControlMsg) })
        },
    };
    let mask_hex = filter
        .mask
        .data
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    let pat_hex = filter
        .pattern
        .data
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(" ");
    let fc_hex = filter
        .flow_control
        .as_ref()
        .map(|m| {
            m.data
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" ")
        })
        .unwrap_or_else(|| "(none)".to_owned());
    let result = {
        let Ok(mut guard) = DEVICE.lock() else {
            return ERR_FAILED;
        };
        match guard.as_mut() {
            None => Err(DeviceError::NotConnected),
            Some(dev) => dev.start_msg_filter(ChannelID, &filter),
        }
    };
    match result {
        Ok(id) => {
            dbg(&format!(
                "[j2534] PassThruStartMsgFilter OK ch={ChannelID} type={FilterType} \
                 mask=[{mask_hex}] pattern=[{pat_hex}] flow=[{fc_hex}] id={id}"
            ));
            unsafe {
                *pFilterID = id;
            }
            STATUS_NOERROR
        }
        Err(e) => {
            dbg(&format!(
                "[j2534] PassThruStartMsgFilter ERR ch={ChannelID} type={FilterType} \
                 mask=[{mask_hex}] pattern=[{pat_hex}] flow=[{fc_hex}] {e}"
            ));
            map_err(e)
        }
    }
}

/// Removes a message filter.  §7.2.10
#[unsafe(no_mangle)]
pub extern "system" fn PassThruStopMsgFilter(ChannelID: u32, FilterID: u32) -> i32 {
    let result = {
        let Ok(mut guard) = DEVICE.lock() else {
            return ERR_FAILED;
        };
        match guard.as_mut() {
            None => Err(DeviceError::NotConnected),
            Some(dev) => dev.stop_msg_filter(ChannelID, FilterID),
        }
    };
    match result {
        Ok(()) => {
            dbg(&format!(
                "[j2534] PassThruStopMsgFilter OK ch={ChannelID} id={FilterID}"
            ));
            STATUS_NOERROR
        }
        Err(e) => {
            dbg(&format!(
                "[j2534] PassThruStopMsgFilter ERR ch={ChannelID} id={FilterID} {e}"
            ));
            map_err(e)
        }
    }
}

/// Sets a programming voltage on a J1962 pin.  §7.2.11
#[unsafe(no_mangle)]
pub extern "system" fn PassThruSetProgrammingVoltage(
    DeviceID: u32,
    PinNumber: u32,
    Voltage: u32,
) -> i32 {
    let target = ProgrammingTarget::Pin(PinNumber);
    let result = {
        let Ok(mut guard) = DEVICE.lock() else {
            return ERR_FAILED;
        };
        match guard.as_mut() {
            None => Err(DeviceError::NotConnected),
            Some(dev) => dev.set_programming_voltage(DeviceID, &target, Voltage),
        }
    };
    match result {
        Ok(()) => STATUS_NOERROR,
        Err(e) => map_err(e),
    }
}

/// Returns firmware, DLL, and API version strings.  §7.2.12
#[unsafe(no_mangle)]
pub extern "system" fn PassThruReadVersion(
    DeviceID: u32,
    pFirmwareVersion: *mut c_char,
    pDllVersion: *mut c_char,
    pApiVersion: *mut c_char,
) -> i32 {
    if pFirmwareVersion.is_null() || pDllVersion.is_null() || pApiVersion.is_null() {
        return ERR_NULL_PARAMETER;
    }
    let result = {
        let Ok(guard) = DEVICE.lock() else {
            return ERR_FAILED;
        };
        match guard.as_ref() {
            None => Err(DeviceError::NotConnected),
            Some(dev) => dev.read_version(DeviceID),
        }
    };
    match result {
        Err(e) => map_err(e),
        Ok(info) => {
            unsafe {
                write_cstr(pFirmwareVersion, &info.firmware);
                write_cstr(pDllVersion, &info.dll);
                write_cstr(pApiVersion, &info.api);
            }
            STATUS_NOERROR
        }
    }
}

/// Returns the last error string.  §7.2.13
#[unsafe(no_mangle)]
pub extern "system" fn PassThruGetLastError(pErrorDescription: *mut c_char) -> i32 {
    if pErrorDescription.is_null() {
        return ERR_NULL_PARAMETER;
    }
    let s = LAST_ERROR.lock().map(|g| g.clone()).unwrap_or_default();
    unsafe {
        write_cstr(pErrorDescription, &s);
    }
    STATUS_NOERROR
}

/// General I/O control.  §7.2.14
#[unsafe(no_mangle)]
pub extern "system" fn PassThruIoctl(
    ChannelID: u32,
    IoctlID: u32,
    pInput: *mut c_void,
    pOutput: *mut c_void,
) -> i32 {
    dbg(&format!(
        "[j2534] PassThruIoctl ch={ChannelID} id=0x{IoctlID:02X}"
    ));
    match IoctlID {
        CLEAR_RX_BUFFER | CLEAR_MSG_FILTERS => {
            let result = {
                let Ok(mut guard) = DEVICE.lock() else {
                    return ERR_FAILED;
                };
                match guard.as_mut() {
                    None => Err(DeviceError::NotConnected),
                    Some(dev) => dev.ioctl(ChannelID, IoctlID, None),
                }
            };
            match result {
                // Devices without such state have nothing to clear.
                Ok(_) | Err(DeviceError::NotSupported) => STATUS_NOERROR,
                Err(e) => {
                    dbg(&format!(
                        "[j2534] PassThruIoctl ERR ch={ChannelID} id=0x{IoctlID:02X} {e}"
                    ));
                    map_err(e)
                }
            }
        }

        // No persistent state to wipe.
        CLEAR_TX_BUFFER | CLEAR_PERIODIC_MSGS | CLEAR_FUNCT_MSG_LOOKUP_TABLE => STATUS_NOERROR,

        READ_VBATT => {
            if pOutput.is_null() {
                return ERR_NULL_PARAMETER;
            }
            let result = {
                let Ok(mut guard) = DEVICE.lock() else {
                    return ERR_FAILED;
                };
                match guard.as_mut() {
                    None => Err(DeviceError::NotConnected),
                    Some(dev) => dev.ioctl(ChannelID, READ_VBATT, None),
                }
            };
            match result {
                Err(e) => {
                    dbg(&format!("[j2534] PassThruIoctl READ_VBATT ERR {e}"));
                    map_err(e)
                }
                Ok(Some(IoctlData::Value(mv))) => {
                    unsafe {
                        *(pOutput as *mut u32) = mv;
                    }
                    dbg(&format!("[j2534] PassThruIoctl READ_VBATT OK {mv}mV"));
                    STATUS_NOERROR
                }
                Ok(_) => {
                    dbg("[j2534] PassThruIoctl READ_VBATT ERR no value returned");
                    ERR_FAILED
                }
            }
        }

        SET_CONFIG => {
            if pInput.is_null() {
                return ERR_NULL_PARAMETER;
            }
            let list = unsafe { &*(pInput as *const SCONFIG_LIST) };
            let params: Vec<j2534_core::types::ConfigParam> =
                if list.NumOfParams > 0 && !list.ConfigPtr.is_null() {
                    unsafe { std::slice::from_raw_parts(list.ConfigPtr, list.NumOfParams as usize) }
                        .iter()
                        .map(|p| j2534_core::types::ConfigParam {
                            parameter: p.Parameter,
                            value: p.Value,
                        })
                        .collect()
                } else {
                    Vec::new()
                };
            let params_summary = params
                .iter()
                .map(|p| format!("{:#x}={}", p.parameter, p.value))
                .collect::<Vec<_>>()
                .join(", ");
            dbg(&format!(
                "[j2534] PassThruIoctl SET_CONFIG ch={ChannelID} params=[{params_summary}]"
            ));
            let result = {
                let Ok(mut guard) = DEVICE.lock() else {
                    return ERR_FAILED;
                };
                match guard.as_mut() {
                    None => Err(DeviceError::NotConnected),
                    Some(dev) => dev.ioctl(ChannelID, SET_CONFIG, Some(&IoctlData::Config(params))),
                }
            };
            match result {
                Ok(_) => STATUS_NOERROR,
                Err(e) => map_err(e),
            }
        }

        // Return spec-defined defaults for any requested parameter.
        GET_CONFIG => {
            if pInput.is_null() {
                return ERR_NULL_PARAMETER;
            }
            let list = unsafe { &*(pInput as *const SCONFIG_LIST) };
            if list.NumOfParams > 0 && !list.ConfigPtr.is_null() {
                let params = unsafe {
                    std::slice::from_raw_parts_mut(list.ConfigPtr, list.NumOfParams as usize)
                };
                for p in params.iter_mut() {
                    p.Value = default_config_value(p.Parameter);
                }
            }
            STATUS_NOERROR
        }

        // ISO 9141 / ISO 14230 5-baud slow init.
        FIVE_BAUD_INIT => {
            if pInput.is_null() {
                return ERR_NULL_PARAMETER;
            }
            let sba = unsafe { &*(pInput as *const SBYTE_ARRAY) };
            if sba.NumOfBytes == 0 || sba.BytePtr.is_null() {
                return ERR_NULL_PARAMETER;
            }
            let addr_bytes =
                unsafe { std::slice::from_raw_parts(sba.BytePtr, sba.NumOfBytes as usize) };
            let result = {
                let Ok(mut guard) = DEVICE.lock() else {
                    return ERR_FAILED;
                };
                match guard.as_mut() {
                    None => Err(DeviceError::NotConnected),
                    Some(dev) => dev.ioctl(
                        ChannelID,
                        FIVE_BAUD_INIT,
                        Some(&IoctlData::Bytes(addr_bytes.to_vec())),
                    ),
                }
            };
            match result {
                Err(e) => map_err(e),
                Ok(output) => {
                    if !pOutput.is_null()
                        && let Some(IoctlData::Bytes(kw)) = output
                    {
                        let sba_out = unsafe { &mut *(pOutput as *mut SBYTE_ARRAY) };
                        let n = kw.len().min(sba_out.NumOfBytes as usize);
                        if n > 0 && !sba_out.BytePtr.is_null() {
                            unsafe {
                                std::ptr::copy_nonoverlapping(kw.as_ptr(), sba_out.BytePtr, n);
                            }
                            sba_out.NumOfBytes = n as u32;
                        }
                    }
                    STATUS_NOERROR
                }
            }
        }

        // ISO 14230 fast init.
        FAST_INIT => {
            let input_data = if pInput.is_null() {
                None
            } else {
                let msg = unsafe { msg_from_c(pInput as *const PASSTHRU_MSG) };
                Some(IoctlData::Bytes(msg.data))
            };
            let input_summary = match input_data.as_ref() {
                Some(IoctlData::Bytes(b)) => {
                    let take = b.len().min(24);
                    let hex = b[..take]
                        .iter()
                        .map(|x| format!("{x:02X}"))
                        .collect::<Vec<_>>()
                        .join(" ");
                    format!("len={} bytes=[{hex}]", b.len())
                }
                _ => "null".to_owned(),
            };
            let result = {
                let Ok(mut guard) = DEVICE.lock() else {
                    return ERR_FAILED;
                };
                match guard.as_mut() {
                    None => Err(DeviceError::NotConnected),
                    Some(dev) => dev.ioctl(ChannelID, FAST_INIT, input_data.as_ref()),
                }
            };
            match result {
                Err(e) => {
                    dbg(&format!(
                        "[j2534] PassThruIoctl FAST_INIT ERR ch={ChannelID} input={input_summary} {e}"
                    ));
                    map_err(e)
                }
                Ok(output) => {
                    let out_summary = match output.as_ref() {
                        Some(IoctlData::Bytes(b)) => {
                            let take = b.len().min(24);
                            let hex = b[..take]
                                .iter()
                                .map(|x| format!("{x:02X}"))
                                .collect::<Vec<_>>()
                                .join(" ");
                            format!("len={} bytes=[{hex}]", b.len())
                        }
                        _ => "(no output)".to_owned(),
                    };
                    dbg(&format!(
                        "[j2534] PassThruIoctl FAST_INIT OK ch={ChannelID} input={input_summary} output={out_summary}"
                    ));
                    if !pOutput.is_null()
                        && let Some(IoctlData::Bytes(data)) = output
                    {
                        let out = unsafe { &mut *(pOutput as *mut PASSTHRU_MSG) };
                        let n = data.len().min(4128);
                        out.ProtocolID = ISO14230;
                        out.RxStatus = 0;
                        out.TxFlags = 0;
                        out.Timestamp = 0;
                        out.DataSize = n as u32;
                        out.ExtraDataIndex = n as u32;
                        out.Data[..n].copy_from_slice(&data[..n]);
                    }
                    STATUS_NOERROR
                }
            }
        }

        _ => ERR_INVALID_IOCTL_ID,
    }
}

fn default_config_value(parameter: u32) -> u32 {
    match parameter {
        DATA_RATE => 10_400,
        LOOPBACK => 0,
        P1_MAX => 40,
        P3_MIN => 110,
        P4_MIN => 10,
        W1 => 300,
        W2 => 20,
        W3 => 20,
        W4 => 50,
        W5 => 300,
        TIDLE => 300,
        TINIL => 25,
        TWUP => 50,
        PARITY => 0,
        DATA_BITS => 0,
        FIVE_BAUD_MOD => 0,
        _ => 0,
    }
}
