//! Tactrix Openport 2.0 J2534 device.
//!
//! # Credits
//!
//! Wire-protocol reverse engineering and the Rust frame layout used here
//! come from the `tuneforge` project by **firefighter-19**:
//! <https://github.com/firefighter-19/tuneforge/tree/master/crates/tuneforge-io/src/tactrix>.
//!
//! That implementation in turn draws on **dschultzca**'s open-source C
//! driver, the original libusb-based Tactrix reference, which also informs
//! the `aty`/`ary` fast-init flow used here:
//! <https://github.com/dschultzca/j2534>.
//!
//! The Device-trait integration and any bugs in this file are local to this
//! crate.
//!
//! # Backend
//!
//! Enable with `--features device-tactrix`.  Bulk I/O goes through
//! `libusb-1.0` (via the `rusb` crate), which talks directly to the OS USB
//! stack on Linux/macOS and routes through any of `WinUSB.sys`, `libusbK`,
//! `libusb-win32`, or UsbDk on Windows.
//!
//! # Driver caveat (Windows)
//!
//! Tactrix Openport 2.0 ships bound to Tactrix's proprietary `openport.sys`
//! driver.  libusb cannot claim the bulk interface until the device is
//! rebound to a libusb-compatible driver (`WinUSB.sys`, `libusbK.sys`,
//! `libusb0.sys`, or UsbDk — e.g. via Zadig / libwdi).  On Linux/macOS no
//! rebinding is required.

pub const META: crate::devices::DeviceMeta = crate::devices::DeviceMeta {
    slug: "tactrix",
    vendor: "Tactrix",
    name: "OPTA: Tactrix OpenPort 2.0",
    key: "OPTA_Tactrix_Openport_2_0",
    protocols: crate::devices::PROTO_ISO9141
        | crate::devices::PROTO_ISO14230
        | crate::devices::PROTO_CAN
        | crate::devices::PROTO_ISO15765,
};

// Parser is feature-independent (pure data); kept at the original module path
// so the `--lib devices::tactrix::protocol` test target still resolves.
pub mod protocol;

pub use protocol::{
    PROTO_CAN, PROTO_ISO9141, PROTO_ISO14230, PROTO_ISO15765, PacketKind, ParseError, TactrixFrame,
    parse_frame,
};

#[cfg(feature = "device-tactrix")]
mod io;

#[cfg(feature = "device-tactrix")]
pub use self::imp::*;

#[cfg(feature = "device-tactrix")]
mod imp {

    use super::io;
    use super::protocol::{PacketKind, ParseError, TactrixFrame, parse_frame};

    use std::collections::{HashMap, VecDeque};
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::time::{Duration, Instant};

    use crate::device::{Device, DeviceInfo};
    use crate::error::{DeviceError, TransportError};
    use crate::types::{Filter, IoctlData, LogicalDescriptor, Msg, ProgrammingTarget, VersionInfo};

    /// Tactrix's FTDI-inherited USB VID.
    pub const TACTRIX_VID: u16 = 0x0403;
    /// USB PID of the Openport 2.0.  Older revisions use different PIDs.
    pub const TACTRIX_OP2_PID: u16 = 0xCC4D;

    // ── J2534 protocol IDs (must match what callers pass to connect) ─────────────

    const J2534_PROTO_J1850VPW: u32 = 1;
    const J2534_PROTO_J1850PWM: u32 = 2;
    const J2534_PROTO_ISO9141: u32 = 3;
    const J2534_PROTO_ISO14230: u32 = 4;
    const J2534_PROTO_CAN: u32 = 5;
    const J2534_PROTO_ISO15765: u32 = 6;

    // ── J2534 ioctl IDs (subset; see SAE J2534-1:2004 §11) ──────────────────────

    const IOCTL_GET_CONFIG: u32 = 0x01;
    const IOCTL_SET_CONFIG: u32 = 0x02;
    const IOCTL_READ_VBATT: u32 = 0x03;
    const IOCTL_FIVE_BAUD_INIT: u32 = 0x04;
    const IOCTL_FAST_INIT: u32 = 0x05;
    const IOCTL_CLEAR_TX_BUFFER: u32 = 0x07;
    const IOCTL_CLEAR_RX_BUFFER: u32 = 0x08;
    const IOCTL_CLEAR_PERIODIC_MSGS: u32 = 0x09;
    const IOCTL_CLEAR_MSG_FILTERS: u32 = 0x0A;

    // ── Tactrix wire constants ───────────────────────────────────────────────────

    const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
    const READ_TIMEOUT: Duration = Duration::from_secs(1);
    const RX_BUF_INITIAL: usize = 2048;
    const RX_CHUNK: usize = 512;

    const FILTER_TYPE_PASS: u8 = 1;
    const FILTER_TYPE_BLOCK: u8 = 2;
    const FILTER_TYPE_FLOW_CONTROL: u8 = 3;

    const RX_STATUS_TX_MSG_TYPE: u32 = 1 << 0;
    const RX_STATUS_START_OF_MESSAGE: u32 = 1 << 1;
    const RX_STATUS_TX_INDICATION: u32 = 1 << 3;
    const RX_STATUS_CAN_29BIT_ID: u32 = 1 << 8;

    const TX_FLAG_ISO15765_FRAME_PAD: u32 = 0x40;
    const TX_FLAG_CAN_29BIT_ID: u32 = 0x100;

    /// Upper bound for collecting already-received frames before a command.
    const DRAIN_LIMIT: Duration = Duration::from_millis(50);

    // ── Backend handle ──────────────────────────────────────────────────────────

    #[cfg(not(test))]
    use io::BulkIo;
    #[cfg(test)]
    use tests::FakeIo as BulkIo;

    /// J2534 device handle for a Tactrix Openport 2.0.
    pub struct TactrixDevice {
        io: Option<BulkIo>,
        rx_buf: Vec<u8>,
        channels: HashMap<u32, ChannelState>,
        /// Data frames that arrived while a `wait_for_*` helper (e.g. the
        /// READ_VBATT ioctl) was blocked waiting for a different reply.  These
        /// must not be dropped — they belong to `read_msgs`, which drains this
        /// queue before pulling new bytes off USB.  Without it, an app that
        /// interleaves ReadMsgs with periodic Ioctl polling loses RX frames.
        stashed_frames: VecDeque<TactrixFrame>,
        next_filter_id: AtomicU32,
        last_error: String,
        firmware: String,
    }

    #[derive(Debug, Clone)]
    struct ChannelState {
        /// J2534 protocol id (3..=6).  Equal to Tactrix channel byte minus `'0'`.
        protocol_id: u32,
        flags: u32,
        baud: u32,
        /// Tactrix uses the protocol id as the channel marker on the wire
        /// (`att<N>`, `atf<N>`, `atc<N>`).
        wire_id: u8,
        /// Caller-installed filters as `(host id, device id returned by arf)`.
        filter_ids: Vec<(u32, u32)>,
        /// Stored config params for `GET_CONFIG` / `SET_CONFIG`.
        config: HashMap<u32, u32>,
    }

    impl TactrixDevice {
        pub fn new() -> Self {
            Self {
                io: None,
                rx_buf: Vec::with_capacity(RX_BUF_INITIAL),
                channels: HashMap::new(),
                stashed_frames: VecDeque::new(),
                next_filter_id: AtomicU32::new(1),
                last_error: String::new(),
                firmware: String::new(),
            }
        }

        fn set_err<E: std::fmt::Display>(&mut self, ctx: &str, e: E) {
            self.last_error = format!("{ctx}: {e}");
        }

        fn io_mut(&mut self) -> Result<&mut BulkIo, DeviceError> {
            self.io.as_mut().ok_or(DeviceError::NotOpen)
        }

        fn channel_mut(&mut self, channel_id: u32) -> Result<&mut ChannelState, DeviceError> {
            self.channels
                .get_mut(&channel_id)
                .ok_or(DeviceError::InvalidChannelId)
        }

        fn send(&mut self, bytes: &[u8], timeout: Duration) -> Result<(), DeviceError> {
            trace_bytes("tactrix TX wire", bytes);
            let io = self.io_mut()?;
            let mut written = 0;
            while written < bytes.len() {
                let n = io.write_bulk(&bytes[written..], timeout)?;
                if n == 0 {
                    return Err(DeviceError::Transport(TransportError::Io(
                        std::io::Error::other("Tactrix bulk write returned 0 bytes"),
                    )));
                }
                written += n;
            }
            Ok(())
        }

        /// Pull bytes off the wire until [`parse_frame`] returns one whole frame,
        /// honouring the supplied deadline.  USB is always polled at least once,
        /// so a zero timeout means "whatever has already arrived".
        fn read_one_frame(&mut self, timeout: Duration) -> Result<TactrixFrame, DeviceError> {
            let deadline = Instant::now() + timeout;
            let mut tmp = [0u8; RX_CHUNK];
            let mut polled = false;
            loop {
                match parse_frame(&self.rx_buf) {
                    Ok((consumed, frame)) => {
                        self.rx_buf.drain(..consumed);
                        trace(&format!("tactrix RX frame: {}", frame_summary(&frame)));
                        return Ok(frame);
                    }
                    Err(ParseError::NeedMoreData) => {}
                    Err(e) => {
                        // Resync on garbage — drop one byte and try again.
                        self.last_error = format!("Tactrix parser desync: {e:?}");
                        trace(&format!("tactrix parser desync: {e:?}, dropping 1 byte"));
                        if !self.rx_buf.is_empty() {
                            self.rx_buf.remove(0);
                            continue;
                        }
                    }
                }

                let remaining = deadline.saturating_duration_since(Instant::now());
                if polled && remaining.is_zero() {
                    return Err(DeviceError::Transport(TransportError::Timeout));
                }
                polled = true;
                let io = self.io_mut()?;
                let n = io.read_bulk(&mut tmp, remaining)?;
                if n > 0 {
                    trace_bytes("tactrix RX wire", &tmp[..n]);
                    self.rx_buf.extend_from_slice(&tmp[..n]);
                }
            }
        }

        /// Park a `Data` frame that surfaced while we were waiting for an ack /
        /// analog reading / etc. so `read_msgs` can deliver it later.  Non-Data
        /// frames (stray acks, identifies) are dropped as before.
        fn maybe_stash(&mut self, frame: TactrixFrame) {
            if let TactrixFrame::Data { .. } = frame {
                self.stashed_frames.push_back(frame);
            }
        }

        /// Next frame for `read_msgs`: stashed frames first, then USB.
        /// `None` means nothing (more) arrived before the deadline.
        fn next_rx_frame(
            &mut self,
            deadline: Instant,
        ) -> Result<Option<TactrixFrame>, DeviceError> {
            if let Some(f) = self.stashed_frames.pop_front() {
                return Ok(Some(f));
            }
            match self.read_one_frame(deadline.saturating_duration_since(Instant::now())) {
                Ok(f) => Ok(Some(f)),
                Err(DeviceError::Transport(TransportError::Timeout)) => Ok(None),
                Err(e) => Err(e),
            }
        }

        /// Collect everything the device has already sent.  Data frames are
        /// stashed; acks of earlier `att` writes are consumed so they cannot be
        /// mistaken for the reply to the next command.
        fn drain_pending(&mut self) -> Result<(), DeviceError> {
            let deadline = Instant::now() + DRAIN_LIMIT;
            while Instant::now() < deadline {
                match self.read_one_frame(Duration::ZERO) {
                    Ok(f) => self.maybe_stash(f),
                    Err(DeviceError::Transport(TransportError::Timeout)) => break,
                    Err(e) => return Err(e),
                }
            }
            Ok(())
        }

        /// Remove one filter on the device (`atk<ch> <id>`).
        fn remove_filter(&mut self, wire: u8, device_filter_id: u32) -> Result<(), DeviceError> {
            self.drain_pending()?;
            self.send(
                format!("atk{wire} {device_filter_id}\r\n").as_bytes(),
                HANDSHAKE_TIMEOUT,
            )?;
            self.wait_for_ack(HANDSHAKE_TIMEOUT).map(|_| ())
        }

        fn wait_for_ack(&mut self, timeout: Duration) -> Result<Option<u8>, DeviceError> {
            let deadline = Instant::now() + timeout;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(DeviceError::Transport(TransportError::Timeout));
                }
                match self.read_one_frame(remaining)? {
                    TactrixFrame::Ack { channel } => return Ok(channel),
                    TactrixFrame::Error { info } => {
                        self.last_error = format!("Tactrix rejected command (are {info})");
                        return Err(DeviceError::Internal(self.last_error.clone()));
                    }
                    other => self.maybe_stash(other), // keep Data frames for read_msgs
                }
            }
        }

        fn wait_for_filter_ack(&mut self, timeout: Duration) -> Result<u32, DeviceError> {
            let deadline = Instant::now() + timeout;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(DeviceError::Transport(TransportError::Timeout));
                }
                match self.read_one_frame(remaining)? {
                    TactrixFrame::FilterAck { id } => return Ok(id),
                    TactrixFrame::Error { info } => {
                        self.last_error = format!("Tactrix rejected filter (are {info})");
                        return Err(DeviceError::Internal(self.last_error.clone()));
                    }
                    other => self.maybe_stash(other),
                }
            }
        }

        fn wait_for_analog_reading(
            &mut self,
            expected_pin: u8,
            timeout: Duration,
        ) -> Result<u32, DeviceError> {
            let deadline = Instant::now() + timeout;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(DeviceError::Transport(TransportError::Timeout));
                }
                match self.read_one_frame(remaining)? {
                    TactrixFrame::AnalogReading { pin, millivolts } if pin == expected_pin => {
                        return Ok(millivolts);
                    }
                    TactrixFrame::AnalogReading { .. } => {} // stray reading for a different pin
                    TactrixFrame::Error { info } => {
                        self.last_error = format!("Tactrix rejected atr (are {info})");
                        return Err(DeviceError::Internal(self.last_error.clone()));
                    }
                    other => self.maybe_stash(other), // keep Data frames for read_msgs
                }
            }
        }

        fn wait_for_fast_init_ack(&mut self, timeout: Duration) -> Result<(u8, u32), DeviceError> {
            let deadline = Instant::now() + timeout;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(DeviceError::Transport(TransportError::Timeout));
                }
                match self.read_one_frame(remaining)? {
                    TactrixFrame::FastInitAck { channel, len } => return Ok((channel, len)),
                    TactrixFrame::Error { info } => {
                        self.last_error = format!("Tactrix rejected fast init (are {info})");
                        return Err(DeviceError::Internal(self.last_error.clone()));
                    }
                    other => self.maybe_stash(other), // keep Data frames for read_msgs
                }
            }
        }

        /// Drain exactly `n` raw bytes from the receive buffer, blocking for USB
        /// reads as needed.  Bytes have no Tactrix `'a' 'r' <proto> …` framing —
        /// used only for the payload that follows a [`TactrixFrame::FastInitAck`].
        fn drain_raw_bytes(&mut self, n: usize, timeout: Duration) -> Result<Vec<u8>, DeviceError> {
            let deadline = Instant::now() + timeout;
            let mut tmp = [0u8; RX_CHUNK];
            while self.rx_buf.len() < n {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(DeviceError::Transport(TransportError::Timeout));
                }
                let io = self.io_mut()?;
                let got = io.read_bulk(&mut tmp, remaining)?;
                if got > 0 {
                    self.rx_buf.extend_from_slice(&tmp[..got]);
                }
            }
            Ok(self.rx_buf.drain(..n).collect())
        }

        fn wait_for_identify(&mut self, timeout: Duration) -> Result<String, DeviceError> {
            let deadline = Instant::now() + timeout;
            loop {
                let remaining = deadline.saturating_duration_since(Instant::now());
                if remaining.is_zero() {
                    return Err(DeviceError::Transport(TransportError::Timeout));
                }
                match self.read_one_frame(remaining)? {
                    TactrixFrame::Identify { info } => return Ok(info),
                    TactrixFrame::Error { info } => {
                        self.last_error = format!("Tactrix rejected identify (are {info})");
                        return Err(DeviceError::Internal(self.last_error.clone()));
                    }
                    other => self.maybe_stash(other),
                }
            }
        }

        fn proto_to_wire(proto: u32) -> Option<u8> {
            // Tactrix accepts ASCII digits '3'..'6' which map directly to J2534
            // protocol ids 3..6.
            match proto {
                J2534_PROTO_ISO9141 => Some(b'3'),
                J2534_PROTO_ISO14230 => Some(b'4'),
                J2534_PROTO_CAN => Some(b'5'),
                J2534_PROTO_ISO15765 => Some(b'6'),
                // Tactrix Openport 2.0 also supports J1850 PWM/VPW on some
                // firmware revisions; not exposed here because the parser does
                // not see those frames in the binary protocol.  Return None to
                // surface a clean InvalidProtocolId.
                _ => None,
            }
        }
    }

    impl Default for TactrixDevice {
        fn default() -> Self {
            Self::new()
        }
    }

    impl Device for TactrixDevice {
        fn open(&mut self, _name: Option<&str>) -> Result<u32, DeviceError> {
            let io =
                BulkIo::open(TACTRIX_VID, TACTRIX_OP2_PID, HANDSHAKE_TIMEOUT).map_err(|e| {
                    self.set_err("open USB device", &e);
                    DeviceError::Transport(e)
                })?;
            self.io = Some(io);
            self.rx_buf.clear();

            // ati — identify
            self.send(b"ati\r\n", HANDSHAKE_TIMEOUT)?;
            let info = self.wait_for_identify(HANDSHAKE_TIMEOUT)?;
            self.firmware = info;

            // ata — attach
            self.send(b"ata\r\n", HANDSHAKE_TIMEOUT)?;
            let _ = self.wait_for_ack(HANDSHAKE_TIMEOUT)?;

            Ok(1)
        }

        fn close(&mut self, _device_id: u32) -> Result<(), DeviceError> {
            // Close all channels we know about, then send `atz` to detach.
            let channels: Vec<u32> = self.channels.keys().copied().collect();
            for ch in channels {
                let _ = self.disconnect(ch);
            }
            if self.io.is_some() {
                let _ = self.send(b"atz\r\n", HANDSHAKE_TIMEOUT);
            }
            self.io = None;
            self.rx_buf.clear();
            self.channels.clear();
            Ok(())
        }

        fn connect(
            &mut self,
            _device_id: u32,
            protocol_id: u32,
            flags: u32,
            baud_rate: u32,
        ) -> Result<u32, DeviceError> {
            let wire_id = Self::proto_to_wire(protocol_id).ok_or(DeviceError::InvalidProtocolId)?;
            let proto_digit = wire_id - b'0';

            let cmd = format!("ato{} {} {} 0\r\n", proto_digit, flags, baud_rate);
            self.send(cmd.as_bytes(), HANDSHAKE_TIMEOUT)?;
            let _ = self.wait_for_ack(HANDSHAKE_TIMEOUT)?;

            // In Tactrix's wire protocol the channel-id and protocol-id are the
            // same number (see dschultzca/j2534 `*pChannelID = protocolID;`).
            let channel_id = protocol_id;
            self.channels.insert(
                channel_id,
                ChannelState {
                    protocol_id,
                    flags,
                    baud: baud_rate,
                    wire_id: proto_digit,
                    filter_ids: Vec::new(),
                    config: HashMap::new(),
                },
            );

            // K-line channels need a PASS-all filter installed at connect time —
            // otherwise the firmware silently drops every incoming byte.  CAN
            // channels require an explicit FLOW_CONTROL filter (registered by
            // the caller via `start_msg_filter`).
            let is_can = matches!(protocol_id, J2534_PROTO_CAN | J2534_PROTO_ISO15765);
            if !is_can {
                let mut atf = Vec::with_capacity(16);
                atf.extend_from_slice(format!("atf{} 1 0 1\r\n", proto_digit).as_bytes());
                atf.extend_from_slice(&[0x00, 0x00]);
                self.send(&atf, HANDSHAKE_TIMEOUT)?;
                // Not recorded in `filter_ids`: the caller did not install it, so
                // CLEAR_MSG_FILTERS must leave it in place.
                let _ = self.wait_for_filter_ack(HANDSHAKE_TIMEOUT)?;
            }

            Ok(channel_id)
        }

        fn disconnect(&mut self, channel_id: u32) -> Result<(), DeviceError> {
            let wire = self.channel_mut(channel_id)?.wire_id;
            let _ = self.send(format!("atc{}\r\n", wire).as_bytes(), HANDSHAKE_TIMEOUT);
            let _ = self.wait_for_ack(HANDSHAKE_TIMEOUT);
            self.channels.remove(&channel_id);
            Ok(())
        }

        fn read_msgs(
            &mut self,
            channel_id: u32,
            count: u32,
            timeout_ms: u32,
        ) -> Result<Vec<Msg>, DeviceError> {
            let ch = self.channel_mut(channel_id)?;
            let protocol_id = ch.protocol_id;
            let is_can_raw = protocol_id == J2534_PROTO_CAN;
            let is_iso15765 = protocol_id == J2534_PROTO_ISO15765;

            let mut msgs = Vec::with_capacity(count as usize);
            let total_deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
            // Timeout 0 is a poll: an empty queue is BUFFER_EMPTY, not a timeout.
            let nothing_received = || {
                if timeout_ms == 0 {
                    DeviceError::BufferEmpty
                } else {
                    DeviceError::Transport(TransportError::Timeout)
                }
            };

            while (msgs.len() as u32) < count {
                // For raw CAN channels, return each wire frame as one J2534
                // message so passive loggers see atomic 8-byte CAN frames
                // instead of a transport-level reassembly stream.
                if is_can_raw {
                    let Some(frame) = self.next_rx_frame(total_deadline)? else {
                        if msgs.is_empty() {
                            return Err(nothing_received());
                        }
                        return Ok(msgs);
                    };
                    match frame {
                        TactrixFrame::Data {
                            kind,
                            payload,
                            timestamp_us,
                            ..
                        } => {
                            if payload.len() < 4 {
                                continue;
                            }

                            let mut rx_status = match kind {
                                PacketKind::TxDone => RX_STATUS_TX_INDICATION,
                                PacketKind::TxLoopback
                                | PacketKind::TxLoopbackStart
                                | PacketKind::LoopbackEnd => RX_STATUS_TX_MSG_TYPE,
                                PacketKind::NormalStart => RX_STATUS_START_OF_MESSAGE,
                                _ => 0,
                            };

                            let can_id = u32::from_be_bytes([
                                payload[0], payload[1], payload[2], payload[3],
                            ]);
                            if can_id > 0x7FF {
                                rx_status |= RX_STATUS_CAN_29BIT_ID;
                            }

                            msgs.push(Msg {
                                protocol_id,
                                msg_handle: 0,
                                rx_status,
                                tx_flags: 0,
                                timestamp: timestamp_us,
                                extra_data_index: payload.len() as u32,
                                data: payload,
                            });
                        }
                        TactrixFrame::Error { info } => {
                            self.last_error = format!("Tactrix error mid-stream: {info}");
                        }
                        _ => {} // stray ack / identify / filter ack — ignore
                    }
                    continue;
                }

                let mut acc: Vec<u8> = Vec::new();
                let mut got_first_data = false;
                let mut ts: u32 = 0;
                let mut started = false;
                let mut consumed: Vec<TactrixFrame> = Vec::new();

                loop {
                    let Some(frame) = self.next_rx_frame(total_deadline)? else {
                        if timeout_ms == 0 {
                            // Polling caller: keep an unfinished message for the
                            // next poll instead of handing out a fragment.
                            for f in consumed.into_iter().rev() {
                                self.stashed_frames.push_front(f);
                            }
                        } else if started && !acc.is_empty() {
                            // Partial — return what we have, like the reference does.
                            break;
                        }
                        if msgs.is_empty() {
                            return Err(nothing_received());
                        }
                        return Ok(msgs);
                    };
                    if timeout_ms == 0
                        && let TactrixFrame::Data {
                            kind: PacketKind::Normal | PacketKind::NormalStart,
                            ..
                        } = &frame
                    {
                        consumed.push(frame.clone());
                    }
                    match frame {
                        TactrixFrame::Data {
                            kind: PacketKind::NormalStart,
                            payload,
                            timestamp_us,
                            ..
                        } => {
                            started = true;
                            if timestamp_us != 0 {
                                ts = timestamp_us;
                            }
                            if !payload.is_empty() {
                                let slice: &[u8] =
                                    if is_iso15765 && got_first_data && payload.len() >= 4 {
                                        &payload[4..]
                                    } else {
                                        &payload
                                    };
                                acc.extend_from_slice(slice);
                                got_first_data = true;
                            }
                        }
                        TactrixFrame::Data {
                            kind: PacketKind::Normal,
                            payload,
                            timestamp_us,
                            ..
                        } => {
                            started = true;
                            if timestamp_us != 0 {
                                ts = timestamp_us;
                            }
                            let slice: &[u8] =
                                if is_iso15765 && got_first_data && payload.len() >= 4 {
                                    &payload[4..]
                                } else {
                                    &payload
                                };
                            acc.extend_from_slice(slice);
                            got_first_data = true;
                        }
                        TactrixFrame::Data {
                            kind: PacketKind::RxEnd | PacketKind::RxEndExtended,
                            payload,
                            timestamp_us,
                            ..
                        } => {
                            if timestamp_us != 0 {
                                ts = timestamp_us;
                            }
                            // On K-line the RxEnd payload is a 4-byte Tactrix
                            // free-running timestamp, not user data — discard it.
                            // On CAN the payload is `<CAN_ID 4B><UDS bytes>`
                            // (single-frame) or the final ISO-TP fragment
                            // prefixed with CAN_ID (multi-frame) — accumulate it.
                            if is_iso15765 && !payload.is_empty() {
                                let slice: &[u8] = if got_first_data && payload.len() >= 4 {
                                    &payload[4..]
                                } else {
                                    &payload
                                };
                                acc.extend_from_slice(slice);
                            }
                            break;
                        }
                        TactrixFrame::Data {
                            kind: PacketKind::TxDone,
                            ..
                        } => {
                            // TX confirmation interleaved with RX on CAN — just
                            // continue reading the actual response.
                        }
                        TactrixFrame::Data {
                            kind:
                                PacketKind::TxLoopback
                                | PacketKind::TxLoopbackStart
                                | PacketKind::LoopbackEnd,
                            ..
                        } => {
                            // Loopback frames — caller did not ask for these by
                            // default.  Skip.  (LOOPBACK config can be added
                            // later via SET_CONFIG.)
                        }
                        TactrixFrame::Data { .. } => {
                            // Other kinds — ignore.
                        }
                        TactrixFrame::Error { info } => {
                            self.last_error = format!("Tactrix error mid-stream: {info}");
                        }
                        _ => {} // stray ack / identify / filter ack — ignore
                    }
                }

                if acc.is_empty() {
                    break;
                }
                msgs.push(Msg {
                    protocol_id,
                    msg_handle: 0,
                    rx_status: 0,
                    tx_flags: 0,
                    timestamp: ts,
                    extra_data_index: acc.len() as u32,
                    data: acc,
                });
            }
            Ok(msgs)
        }

        fn write_msgs(
            &mut self,
            channel_id: u32,
            msgs: &[Msg],
            timeout_ms: u32,
        ) -> Result<u32, DeviceError> {
            let ch = self.channel_mut(channel_id)?;
            let wire = ch.wire_id;
            let protocol_id = ch.protocol_id;
            let is_iso15765 = protocol_id == J2534_PROTO_ISO15765;

            let timeout = if timeout_ms == 0 {
                HANDSHAKE_TIMEOUT
            } else {
                Duration::from_millis(timeout_ms as u64)
            };

            let mut sent = 0u32;
            for m in msgs {
                // For CAN/ISO15765 the Msg.data convention is `<CAN_ID 4B BE><payload>`,
                // which is exactly what Tactrix `att` expects on the wire.  The
                // ISO15765_FRAME_PAD flag is an ISO-TP directive (pad single
                // frames to 8 bytes) and applies ONLY to ISO15765 (proto 6).
                // Forcing it on a raw CAN channel makes the firmware treat the
                // channel as ISO-TP and mis-handle plain frames.
                let tx_flags: u32 = if is_iso15765 {
                    m.tx_flags | TX_FLAG_ISO15765_FRAME_PAD
                } else {
                    m.tx_flags
                };
                let header = format!("att{} {} {}\r\n", wire, m.data.len(), tx_flags);
                let mut frame = Vec::with_capacity(header.len() + m.data.len());
                frame.extend_from_slice(header.as_bytes());
                frame.extend_from_slice(&m.data);
                self.send(&frame, timeout)?;
                sent += 1;
            }
            Ok(sent)
        }

        fn start_periodic_msg(
            &mut self,
            _channel_id: u32,
            _msg: &Msg,
            _interval_ms: u32,
        ) -> Result<u32, DeviceError> {
            // Tactrix Openport 2.0 has no on-device periodic-message engine.
            // A software timer would belong above this driver, not here.
            self.last_error = "periodic messages are not implemented for Tactrix".into();
            Err(DeviceError::NotSupported)
        }

        fn stop_periodic_msg(&mut self, _channel_id: u32, _msg_id: u32) -> Result<(), DeviceError> {
            Err(DeviceError::NotSupported)
        }

        fn start_msg_filter(
            &mut self,
            channel_id: u32,
            filter: &Filter,
        ) -> Result<u32, DeviceError> {
            let ch = self.channel_mut(channel_id)?;
            let wire = ch.wire_id;
            let protocol_id = ch.protocol_id;
            let is_iso15765 = protocol_id == J2534_PROTO_ISO15765;

            let filter_type_byte: u8 = match filter.filter_type {
                1 => FILTER_TYPE_PASS,
                2 => FILTER_TYPE_BLOCK,
                3 => FILTER_TYPE_FLOW_CONTROL,
                _ => {
                    return Err(DeviceError::InvalidParam {
                        param: 0,
                        value: filter.filter_type,
                    });
                }
            };

            // Wire format: `atf<ch> <type> <txflags> <data_size>\r\n<mask><pattern>[<flow>]`
            // ISO15765_FRAME_PAD (0x40) is an ISO-TP directive and belongs only
            // on ISO15765 (proto 6) filters.  On a raw CAN (proto 5) PASS/BLOCK
            // filter it makes the firmware expect ISO-TP padding and stop
            // forwarding ordinary CAN frames — breaking passive logging.
            // Raw CAN filters do carry the caller's 29-bit flag, as in the reference
            // driver: channels opened with CAN_ID_BOTH see both ID lengths.
            let tx_flags = if is_iso15765 {
                TX_FLAG_ISO15765_FRAME_PAD
            } else {
                filter.mask.tx_flags & TX_FLAG_CAN_29BIT_ID
            };
            let data_size = filter.mask.data.len();
            if data_size == 0 || data_size != filter.pattern.data.len() {
                return Err(DeviceError::InvalidParam {
                    param: 1,
                    value: data_size as u32,
                });
            }
            if filter_type_byte == FILTER_TYPE_FLOW_CONTROL {
                // Flow control filter must supply a flow_control message of the
                // same data_size — typically 4 bytes (CAN ID).
                let fc = filter
                    .flow_control
                    .as_ref()
                    .ok_or(DeviceError::InvalidParam { param: 2, value: 0 })?;
                if fc.data.len() != data_size {
                    return Err(DeviceError::InvalidParam {
                        param: 2,
                        value: fc.data.len() as u32,
                    });
                }
            }

            let header = format!(
                "atf{} {} {} {}\r\n",
                wire, filter_type_byte, tx_flags, data_size
            );
            let mut buf = Vec::with_capacity(header.len() + data_size * 3);
            buf.extend_from_slice(header.as_bytes());
            buf.extend_from_slice(&filter.mask.data);
            buf.extend_from_slice(&filter.pattern.data);
            if filter_type_byte == FILTER_TYPE_FLOW_CONTROL
                && let Some(fc) = filter.flow_control.as_ref()
            {
                buf.extend_from_slice(&fc.data);
            }

            self.send(&buf, HANDSHAKE_TIMEOUT)?;
            let fid = self.wait_for_filter_ack(HANDSHAKE_TIMEOUT)?;
            // Hand back a host-side id; Tactrix's own ack id is stored in the
            // channel for removal.
            let our_id = self.next_filter_id.fetch_add(1, Ordering::Relaxed);
            if let Some(ch) = self.channels.get_mut(&channel_id) {
                ch.filter_ids.push((our_id, fid));
            }
            Ok(our_id)
        }

        fn stop_msg_filter(&mut self, channel_id: u32, filter_id: u32) -> Result<(), DeviceError> {
            let ch = self.channel_mut(channel_id)?;
            let wire = ch.wire_id;
            let (_, device_id) = ch
                .filter_ids
                .iter()
                .copied()
                .find(|&(host, _)| host == filter_id)
                .ok_or(DeviceError::InvalidParam {
                    param: 0,
                    value: filter_id,
                })?;
            self.remove_filter(wire, device_id)?;
            self.channel_mut(channel_id)?
                .filter_ids
                .retain(|&(host, _)| host != filter_id);
            Ok(())
        }

        fn set_programming_voltage(
            &mut self,
            _device_id: u32,
            _target: &ProgrammingTarget,
            _voltage_mv: u32,
        ) -> Result<(), DeviceError> {
            // Openport 2.0 has no programmable voltage pin.
            Err(DeviceError::NotSupported)
        }

        fn read_version(&self, _device_id: u32) -> Result<VersionInfo, DeviceError> {
            if self.io.is_none() {
                return Err(DeviceError::NotOpen);
            }
            Ok(VersionInfo {
                firmware: if self.firmware.is_empty() {
                    "Tactrix Openport 2.0".into()
                } else {
                    self.firmware.clone()
                },
                dll: env!("CARGO_PKG_VERSION").to_owned(),
                api: "04.04".to_owned(),
            })
        }

        fn get_last_error(&self) -> String {
            self.last_error.clone()
        }

        fn ioctl(
            &mut self,
            control_target: u32,
            ioctl_id: u32,
            input: Option<&IoctlData>,
        ) -> Result<Option<IoctlData>, DeviceError> {
            match ioctl_id {
                IOCTL_GET_CONFIG => {
                    let ch = self.channel_mut(control_target)?;
                    let params = match input {
                        Some(IoctlData::Config(p)) => p,
                        _ => return Err(DeviceError::NullParameter),
                    };
                    let mut out = Vec::with_capacity(params.len());
                    for p in params {
                        let value = ch.config.get(&p.parameter).copied().unwrap_or(0);
                        out.push(crate::types::ConfigParam {
                            parameter: p.parameter,
                            value,
                        });
                    }
                    Ok(Some(IoctlData::Config(out)))
                }
                IOCTL_SET_CONFIG => {
                    let wire = self.channel_mut(control_target)?.wire_id;
                    let params: Vec<crate::types::ConfigParam> = match input {
                        Some(IoctlData::Config(p)) => p.clone(),
                        _ => return Err(DeviceError::NullParameter),
                    };

                    // Forward each (parameter, value) to Tactrix as
                    // `ats<channel> <param> <value>\r\n`.  Tactrix's `ats`
                    // parameter IDs are J2534 SCONFIG IDs in decimal form —
                    // notably TIDLE (20), TINIL (21), TWUP (22), and the
                    // P/W series — which need to be set before the first
                    // `att` so the firmware's init pulse uses the timings
                    // the caller requested (e.g. Honda PGM-FI's 70 ms / 130 ms
                    // K-line wakeup).
                    //
                    // Best-effort: if Tactrix rejects a parameter we record
                    // it in last_error and keep going so other parameters
                    // still take effect.
                    for p in &params {
                        let cmd = format!("ats{} {} {}\r\n", wire, p.parameter, p.value);
                        if let Err(e) = self.send(cmd.as_bytes(), HANDSHAKE_TIMEOUT) {
                            self.last_error = format!(
                                "ats forward for param={:#x} value={} failed: {e}",
                                p.parameter, p.value
                            );
                            continue;
                        }
                        if let Err(e) = self.wait_for_ack(HANDSHAKE_TIMEOUT) {
                            self.last_error = format!(
                                "ats ack for param={:#x} value={}: {e}",
                                p.parameter, p.value
                            );
                        }
                    }

                    let ch = self.channel_mut(control_target)?;
                    for p in &params {
                        ch.config.insert(p.parameter, p.value);
                    }
                    Ok(None)
                }
                IOCTL_READ_VBATT => {
                    // Tactrix reads any J1962 pin as an analog input via
                    // `atr <pin>\r\n`; the reply is `arr <pin> <millivolts>\r\n`.
                    // J2534 v04.04 READ_VBATT is defined as the voltage on
                    // pin 16 (battery positive).
                    const PIN_VBATT: u8 = 16;
                    let cmd = format!("atr {}\r\n", PIN_VBATT);
                    self.send(cmd.as_bytes(), HANDSHAKE_TIMEOUT)?;
                    let mv = self.wait_for_analog_reading(PIN_VBATT, HANDSHAKE_TIMEOUT)?;
                    Ok(Some(IoctlData::Value(mv)))
                }
                IOCTL_CLEAR_RX_BUFFER => {
                    // Parse rather than discard raw bytes, so a frame that is
                    // only half received cannot desync the parser.
                    let marker = self.channel_mut(control_target)?.wire_id + b'0';
                    self.drain_pending()?;
                    self.stashed_frames.retain(|f| {
                        !matches!(f, TactrixFrame::Data { protocol_byte, .. } if *protocol_byte == marker)
                    });
                    Ok(None)
                }
                IOCTL_CLEAR_TX_BUFFER => Ok(None),
                IOCTL_CLEAR_MSG_FILTERS => {
                    // The device only has 10 filter slots, so they must really be
                    // freed or later `atf` commands fail with `are 12`.
                    let ch = self.channel_mut(control_target)?;
                    let wire = ch.wire_id;
                    let mut result = Ok(None);
                    for (host_id, device_id) in std::mem::take(&mut ch.filter_ids) {
                        if let Err(e) = self.remove_filter(wire, device_id) {
                            trace(&format!("removing filter {device_id} failed: {e}"));
                            self.channel_mut(control_target)?
                                .filter_ids
                                .push((host_id, device_id));
                            result = Err(e);
                        }
                    }
                    result
                }
                IOCTL_CLEAR_PERIODIC_MSGS => Ok(None),
                IOCTL_FAST_INIT => {
                    let wire = self.channel_mut(control_target)?.wire_id;

                    // Tactrix's firmware silently drops its K-line timing
                    // configuration if the bus goes idle (e.g. the ECU lost
                    // power and re-booted).  Spec-compliant J2534 callers only
                    // call SET_CONFIG once per channel, so by re-applying every
                    // cached (param, value) pair right before each fast-init we
                    // ensure the wakeup pulse always runs with the user's
                    // intended timings — matching what the stock Tactrix DLL
                    // does implicitly.
                    let cached: Vec<crate::types::ConfigParam> = {
                        let ch = self.channel_mut(control_target)?;
                        ch.config
                            .iter()
                            .map(|(&parameter, &value)| crate::types::ConfigParam {
                                parameter,
                                value,
                            })
                            .collect()
                    };
                    for p in &cached {
                        let cmd = format!("ats{} {} {}\r\n", wire, p.parameter, p.value);
                        if let Err(e) = self.send(cmd.as_bytes(), HANDSHAKE_TIMEOUT) {
                            self.last_error = format!(
                                "ats re-apply for param={:#x} value={} failed: {e}",
                                p.parameter, p.value
                            );
                            continue;
                        }
                        let _ = self.wait_for_ack(HANDSHAKE_TIMEOUT);
                    }

                    // Accept both null and empty input.  Spec-strict callers pass
                    // the StartCommunication request bytes; some apps (notably
                    // Honda PGM-FI tools) call FAST_INIT with no data, expecting
                    // only the wakeup pulse to be emitted and intending to drive
                    // the init message exchange themselves via WriteMsgs.
                    let input_bytes: Vec<u8> = match input {
                        Some(IoctlData::Bytes(b)) => b.clone(),
                        None => Vec::new(),
                        _ => return Err(DeviceError::NullParameter),
                    };

                    // `aty<channel> <data_len> 0\r\n<data bytes>` — Tactrix performs
                    // its fast-init wakeup pattern on the K-line (firmware default
                    // is 25 ms low / 25 ms high; custom timings via SET_CONFIG
                    // TINIL/TWUP are **not** forwarded to Tactrix — the wire
                    // command for that is undocumented), then transmits any data
                    // bytes that follow and returns the ECU's response.
                    let header = format!("aty{} {} 0\r\n", wire, input_bytes.len());
                    let mut cmd = Vec::with_capacity(header.len() + input_bytes.len());
                    cmd.extend_from_slice(header.as_bytes());
                    cmd.extend_from_slice(&input_bytes);
                    self.send(&cmd, HANDSHAKE_TIMEOUT)?;

                    let (_ack_ch, reply_len) = self.wait_for_fast_init_ack(HANDSHAKE_TIMEOUT)?;
                    if reply_len == 0 {
                        return Ok(Some(IoctlData::Bytes(Vec::new())));
                    }
                    let resp = self.drain_raw_bytes(reply_len as usize, HANDSHAKE_TIMEOUT)?;
                    Ok(Some(IoctlData::Bytes(resp)))
                }
                IOCTL_FIVE_BAUD_INIT => {
                    // dschultzca/j2534 doesn't implement 5-baud init either; the
                    // Tactrix wire command for it is not publicly documented.
                    self.last_error = "FIVE_BAUD_INIT is not implemented for Tactrix".into();
                    Err(DeviceError::NotSupported)
                }
                _ => {
                    self.last_error = format!("unhandled ioctl id {ioctl_id:#x}");
                    Err(DeviceError::NotSupported)
                }
            }
        }

        // ── v5.00-only methods ────────────────────────────────────────────────

        fn scan_for_devices(&mut self) -> Result<u32, DeviceError> {
            // Reported count matches what get_next_device will yield.
            let n = io::count_attached(TACTRIX_VID, TACTRIX_OP2_PID);
            Ok(n)
        }

        fn get_next_device(&mut self) -> Result<DeviceInfo, DeviceError> {
            if io::count_attached(TACTRIX_VID, TACTRIX_OP2_PID) == 0 {
                return Err(DeviceError::NotConnected);
            }
            Ok(DeviceInfo {
                name: "Tactrix Openport 2.0".to_owned(),
                available: 1,
                dll_fw_status: 0,
                connect_media: 2,          // wired
                connect_speed: 12_000_000, // USB FS
                signal_quality: 0xFFFF_FFFF,
                signal_strength: 0xFFFF_FFFF,
            })
        }

        fn logical_connect(
            &mut self,
            _physical_channel_id: u32,
            _protocol_id: u32,
            _flags: u32,
            _descriptor: &LogicalDescriptor,
        ) -> Result<u32, DeviceError> {
            Err(DeviceError::NotSupported)
        }

        fn logical_disconnect(&mut self, _channel_id: u32) -> Result<(), DeviceError> {
            Err(DeviceError::NotSupported)
        }

        fn select(
            &mut self,
            _channel_ids: &[u32],
            _threshold: u32,
            _timeout_ms: u32,
        ) -> Result<Vec<u32>, DeviceError> {
            Err(DeviceError::NotSupported)
        }

        fn queue_msgs(&mut self, channel_id: u32, msgs: &[Msg]) -> Result<u32, DeviceError> {
            // v5.00 QUEUE = non-blocking write.  Forward with timeout=0; the
            // bulk write itself is fast enough that this is a reasonable
            // approximation absent a real TX queue.
            self.write_msgs(channel_id, msgs, 0)
        }
    }

    impl Drop for TactrixDevice {
        fn drop(&mut self) {
            let _ = self.close(0);
        }
    }

    // ── Diagnostic trace (mirrors j2534-0404's dbg() into %TEMP%\j2534-0404.log) ──

    fn frame_summary(f: &TactrixFrame) -> String {
        match f {
            TactrixFrame::Ack { channel } => format!("Ack(channel={channel:?})"),
            TactrixFrame::Identify { info } => format!("Identify({info:?})"),
            TactrixFrame::Error { info } => format!("Error({info:?})"),
            TactrixFrame::FilterAck { id } => format!("FilterAck(id={id})"),
            TactrixFrame::FastInitAck { channel, len } => {
                format!("FastInitAck(channel={channel} len={len})")
            }
            TactrixFrame::AnalogReading { pin, millivolts } => {
                format!("AnalogReading(pin={pin} mV={millivolts})")
            }
            TactrixFrame::Data {
                protocol_byte,
                kind,
                timestamp_us,
                payload,
            } => {
                let take = payload.len().min(24);
                let hex: String = payload[..take]
                    .iter()
                    .map(|b| format!("{b:02X}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                format!(
                    "Data(proto={protocol_byte:#04X} kind={kind:?} ts_us={timestamp_us} \
                 len={} payload=[{hex}{}])",
                    payload.len(),
                    if payload.len() > take { " …" } else { "" }
                )
            }
        }
    }

    fn trace_bytes(label: &str, bytes: &[u8]) {
        let take = bytes.len().min(48);
        let hex: String = bytes[..take]
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        trace(&format!(
            "{label}: {} bytes [{hex}{}]",
            bytes.len(),
            if bytes.len() > take { " …" } else { "" }
        ));
    }

    #[cfg(windows)]
    fn trace(msg: &str) {
        use std::io::Write;
        use std::os::windows::ffi::OsStrExt;
        let line = format!("[tactrix] {msg}");
        let wide: Vec<u16> = std::ffi::OsStr::new(&line)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        unsafe {
            windows_sys::Win32::System::Diagnostics::Debug::OutputDebugStringW(wide.as_ptr());
        }
        if let Ok(temp) = std::env::var("TEMP") {
            let path = format!(r"{temp}\j2534-0404.log");
            if let Ok(mut f) = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
            {
                let _ = writeln!(f, "{line}");
            }
        }
    }

    #[cfg(not(windows))]
    fn trace(_msg: &str) {}

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Firmware stand-in: 10 filter slots, one bulk read per queued chunk.
        pub struct FakeIo {
            rx: VecDeque<Vec<u8>>,
            slots: [bool; 10],
        }

        impl FakeIo {
            pub fn open(_vid: u16, _pid: u16, _timeout: Duration) -> Result<Self, TransportError> {
                Ok(Self {
                    rx: VecDeque::new(),
                    slots: [false; 10],
                })
            }

            pub fn write_bulk(&mut self, buf: &[u8], _: Duration) -> Result<usize, TransportError> {
                let eol = buf.iter().position(|&b| b == b'\r').unwrap();
                let cmd = std::str::from_utf8(&buf[..eol]).unwrap();
                let reply = match &cmd[..3] {
                    "ati" => "ari test\r\n".to_owned(),
                    "atf" => match self.slots.iter().position(|used| !used) {
                        Some(i) => {
                            self.slots[i] = true;
                            format!("arf{} {i} 0\r\n", &cmd[3..4])
                        }
                        None => "are 12\r\n".to_owned(),
                    },
                    "atk" => {
                        let id: usize = cmd[5..].parse().unwrap();
                        if std::mem::replace(&mut self.slots[id], false) {
                            "aro\r\n".to_owned()
                        } else {
                            "are 22\r\n".to_owned()
                        }
                    }
                    _ => "aro\r\n".to_owned(),
                };
                self.rx.push_back(reply.into_bytes());
                Ok(buf.len())
            }

            pub fn read_bulk(
                &mut self,
                buf: &mut [u8],
                _: Duration,
            ) -> Result<usize, TransportError> {
                let chunk = self.rx.pop_front().ok_or(TransportError::Timeout)?;
                buf[..chunk.len()].copy_from_slice(&chunk);
                Ok(chunk.len())
            }
        }

        fn connected(protocol: u32) -> (TactrixDevice, u32) {
            let mut dev = TactrixDevice::new();
            dev.open(None).unwrap();
            let ch = dev.connect(1, protocol, 0x800, 500_000).unwrap();
            (dev, ch)
        }

        fn receive(dev: &mut TactrixDevice, bytes: &[u8]) {
            dev.io.as_mut().unwrap().rx.push_back(bytes.to_vec());
        }

        fn used_slots(dev: &TactrixDevice) -> usize {
            dev.io
                .as_ref()
                .unwrap()
                .slots
                .iter()
                .filter(|s| **s)
                .count()
        }

        fn msg(data: &[u8]) -> Msg {
            Msg {
                data: data.to_vec(),
                ..Default::default()
            }
        }

        fn pass_filter(id: [u8; 4]) -> Filter {
            Filter {
                filter_type: 1,
                mask: msg(&[0, 0, 7, 0xFF]),
                pattern: msg(&id),
                flow_control: None,
            }
        }

        /// CAN reply frame: 7E8 02 7E 00 (TesterPresent OK).
        const CAN_REPLY: [u8; 21] = [
            b'a', b'r', 0x35, 0x11, 0x00, 0x3C, 0x58, 0xFE, 0xB6, 0x00, 0x00, 0x07, 0xE8, 0x02,
            0x7E, 0x00, 0x55, 0x55, 0x55, 0x55, 0x55,
        ];

        #[test]
        fn zero_timeout_read_polls_usb() {
            let (mut dev, ch) = connected(J2534_PROTO_CAN);
            dev.write_msgs(ch, &[msg(&[0, 0, 7, 0xE0, 2, 0x3E, 0])], 0)
                .unwrap();
            receive(&mut dev, &CAN_REPLY);
            let msgs = dev.read_msgs(ch, 1, 0).unwrap();
            assert_eq!(msgs.len(), 1);
            assert_eq!(msgs[0].data, CAN_REPLY[9..]);
        }

        #[test]
        fn empty_poll_is_buffer_empty_and_empty_wait_is_timeout() {
            for protocol in [J2534_PROTO_CAN, J2534_PROTO_ISO15765] {
                let (mut dev, ch) = connected(protocol);
                assert!(matches!(
                    dev.read_msgs(ch, 1, 0),
                    Err(DeviceError::BufferEmpty)
                ));
                assert!(matches!(
                    dev.read_msgs(ch, 1, 5),
                    Err(DeviceError::Transport(TransportError::Timeout))
                ));
            }
        }

        #[test]
        fn received_messages_survive_a_timeout_before_count_is_reached() {
            let (mut dev, ch) = connected(J2534_PROTO_CAN);
            receive(&mut dev, &CAN_REPLY);
            assert_eq!(dev.read_msgs(ch, 10, 5).unwrap().len(), 1);
        }

        /// Frame from issue #1: `RxEnd` arrives, the host asked for more than
        /// one message, and the read must still deliver it.
        #[test]
        fn isotp_reply_is_delivered_when_fewer_messages_than_requested_arrive() {
            let (mut dev, ch) = connected(J2534_PROTO_ISO15765);
            let reply = [0x18, 0xDA, 0xF1, 0x10, 0x41, 0x00, 0x7D, 0x3E, 0xC0, 0x11];
            let mut frame = vec![b'a', b'r', 0x36, 15, 0x40, 0, 0, 0, 1];
            frame.extend_from_slice(&reply);
            receive(&mut dev, &frame);
            let msgs = dev.read_msgs(ch, 10, 20).unwrap();
            assert_eq!(msgs.len(), 1);
            assert_eq!(msgs[0].data, reply);
        }
        #[test]
        fn polling_never_returns_a_partial_isotp_message() {
            let (mut dev, ch) = connected(J2534_PROTO_ISO15765);
            let part = |kind: u8, data: &[u8]| {
                let mut f = vec![b'a', b'r', 0x36, (9 + data.len()) as u8, kind];
                f.extend_from_slice(&[0, 0, 0, 1, 0, 0, 7, 0xE8]);
                f.extend_from_slice(data);
                f
            };
            receive(&mut dev, &part(0x00, &[0x62, 0xF1]));
            assert!(matches!(
                dev.read_msgs(ch, 1, 0),
                Err(DeviceError::BufferEmpty)
            ));
            receive(&mut dev, &part(0x40, &[0x90, 0x41]));
            let msgs = dev.read_msgs(ch, 1, 0).unwrap();
            assert_eq!(msgs[0].data, [0, 0, 7, 0xE8, 0x62, 0xF1, 0x90, 0x41]);
        }

        #[test]
        fn clearing_filters_frees_device_slots() {
            let (mut dev, ch) = connected(J2534_PROTO_CAN);
            // Hosts may clear and re-install their filters any number of times.
            for _ in 0..20 {
                dev.ioctl(ch, IOCTL_CLEAR_MSG_FILTERS, None).unwrap();
                dev.start_msg_filter(ch, &pass_filter([0, 0, 7, 0xE8]))
                    .unwrap();
                dev.start_msg_filter(ch, &pass_filter([0; 4])).unwrap();
                assert_eq!(used_slots(&dev), 2);
            }
        }

        #[test]
        fn stop_msg_filter_removes_only_that_filter() {
            let (mut dev, ch) = connected(J2534_PROTO_CAN);
            let a = dev.start_msg_filter(ch, &pass_filter([0; 4])).unwrap();
            let b = dev.start_msg_filter(ch, &pass_filter([0; 4])).unwrap();
            dev.stop_msg_filter(ch, b).unwrap();
            assert_eq!(dev.io.as_ref().unwrap().slots[..2], [true, false]);
            assert!(dev.stop_msg_filter(ch, b).is_err());
            dev.stop_msg_filter(ch, a).unwrap();
            assert_eq!(used_slots(&dev), 0);
        }

        #[test]
        fn clearing_filters_keeps_received_data_and_kline_default_filter() {
            let (mut dev, ch) = connected(J2534_PROTO_CAN);
            dev.start_msg_filter(ch, &pass_filter([0; 4])).unwrap();
            receive(&mut dev, &CAN_REPLY);
            dev.ioctl(ch, IOCTL_CLEAR_MSG_FILTERS, None).unwrap();
            assert_eq!(dev.read_msgs(ch, 1, 0).unwrap().len(), 1);

            let (mut dev, ch) = connected(J2534_PROTO_ISO14230);
            dev.ioctl(ch, IOCTL_CLEAR_MSG_FILTERS, None).unwrap();
            assert_eq!(used_slots(&dev), 1);
        }

        #[test]
        fn clear_rx_buffer_discards_pending_data() {
            let (mut dev, ch) = connected(J2534_PROTO_CAN);
            receive(&mut dev, &CAN_REPLY);
            dev.ioctl(ch, IOCTL_CLEAR_RX_BUFFER, None).unwrap();
            assert!(matches!(
                dev.read_msgs(ch, 1, 0),
                Err(DeviceError::BufferEmpty)
            ));
        }
    }
} // mod imp
