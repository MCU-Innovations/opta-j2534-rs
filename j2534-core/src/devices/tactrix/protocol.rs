//! Tactrix Openport 2.0 wire-frame parser.
//!
//! [`parse_frame`] decodes one logical frame from the start of `raw`,
//! returning `(consumed_bytes, frame)` or [`ParseError`].
//!
//! # Credits
//!
//! Ported (with comments translated to English) from the `tuneforge`
//! project by **firefighter-19**:
//! <https://github.com/firefighter-19/tuneforge/blob/master/crates/tuneforge-io/src/tactrix/protocol.rs>.
//! That parser was in turn derived from **dschultzca**'s C reference
//! driver: <https://github.com/dschultzca/j2534>.  The unit tests below
//! are kept verbatim from the upstream Rust file.

/// Protocol-id byte that Tactrix puts in binary data-frame headers
/// (and the literal ASCII digit accepted by the `ato<N>` command —
/// `0x33 = '3'`, etc).
pub const PROTO_ISO9141: u8 = 0x33;
pub const PROTO_ISO14230: u8 = 0x34;
pub const PROTO_CAN: u8 = 0x35;
pub const PROTO_ISO15765: u8 = 0x36;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TactrixFrame {
    /// `aro\r\n` (plain ack) or `aro<digit>\r\n` (ack carrying a channel-id,
    /// returned for `ato`).
    Ack { channel: Option<u8> },
    /// `ari <firmware-info>\r\n` — reply to `ati`.
    Identify { info: String },
    /// `are<details>\r\n` — error response.  Not fatal at the parser level;
    /// the handshake layer decides whether to abort.
    Error { info: String },
    /// `arf<filter_id>\r\n` — ack for `atf` (start-msg-filter).
    FilterAck { id: u32 },
    /// `ary<channel> <len>\r\n` — ack for `aty` (K-line fast init).  Announces
    /// that `len` raw bytes of the ECU's StartCommunication response are
    /// about to arrive on the bulk IN pipe (no `'a' 'r' <proto> …` framing).
    FastInitAck { channel: u8, len: u32 },
    /// `arw<channel> <key1> <key2>\r\n` — ack for `atw` (K-line five-baud
    /// init).  Carries the ECU's two key bytes in decimal (the `0x55` sync
    /// byte is consumed by the firmware and not returned).
    FiveBaudAck { channel: u8, key1: u8, key2: u8 },
    /// `arr <pin> <millivolts>\r\n` — response to `atr <pin>` (read analog
    /// input).  Used by `READ_VBATT` against J1962 pin 16.
    AnalogReading { pin: u8, millivolts: u32 },
    /// Binary data frame.
    Data {
        /// Channel marker `0x33..=0x36`, equal to the protocol byte from `ato`.
        protocol_byte: u8,
        kind: PacketKind,
        /// Microsecond timestamp from the device (big-endian on the wire).
        /// Zero for K-line where the firmware does not insert a timestamp.
        timestamp_us: u32,
        payload: Vec<u8>,
    },
}

/// Type of a binary frame (the `pkt_type` byte on the wire).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PacketKind {
    /// `0x00` — normal message with payload.
    Normal,
    /// `0x10` — TX completion indication.
    TxDone,
    /// `0x20` — loopback of a transmitted message.
    TxLoopback,
    /// `0x40` — end-of-RX indication.
    RxEnd,
    /// `0x44` — end-of-RX with extended address.
    RxEndExtended,
    /// `0x60` — end-of-loopback message.
    LoopbackEnd,
    /// `0x80` — start of a normal message (long frames are chunked).
    NormalStart,
    /// `0xA0` — start of TX-loopback.
    TxLoopbackStart,
    /// Anything else.
    Other(u8),
}

impl PacketKind {
    #[must_use]
    pub const fn from_byte(b: u8) -> Self {
        // Tactrix firmware ORs J2534 RxStatus flag bits into the kind byte:
        //   bit 0x02 = START_OF_MESSAGE
        //   bit 0x08 = TX_DONE-status (v5.00) / reserved (v4.04)
        // Both are status indicators, not part of the kind, so strip them
        // before matching.  Bit 0x04 (RX_BREAK) is *not* stripped — `0x44`
        // (`RxEndExtended`) is a distinct kind, distinguishable from `0x40`
        // (`RxEnd`) only by that bit.
        let n = b & !0x0A;
        match n {
            0x00 => Self::Normal,
            0x10 => Self::TxDone,
            0x20 => Self::TxLoopback,
            0x40 => Self::RxEnd,
            0x44 => Self::RxEndExtended,
            0x60 => Self::LoopbackEnd,
            0x80 => Self::NormalStart,
            0xA0 => Self::TxLoopbackStart,
            _ => Self::Other(b),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    /// Not enough bytes — caller must accumulate more.
    NeedMoreData,
    /// Start marker `'a' 'r'` not present at offset 0.
    BadStartMarker,
    /// Binary `len` field below the minimum (1).
    InvalidLen,
    /// ASCII frame body was not valid UTF-8.
    InvalidUtf8,
    /// Third byte was not in `{'o','i','e','f', 0x33..=0x36}`.
    UnknownDiscriminator(u8),
}

/// Parse exactly one frame from the start of `raw`.  Returns the number of
/// bytes consumed and the decoded frame.  On [`ParseError::NeedMoreData`] the
/// caller must read more bytes and retry.
pub fn parse_frame(raw: &[u8]) -> Result<(usize, TactrixFrame), ParseError> {
    if raw.len() < 3 {
        return Err(ParseError::NeedMoreData);
    }
    if raw[0] != b'a' || raw[1] != b'r' {
        return Err(ParseError::BadStartMarker);
    }
    match raw[2] {
        b'o' => parse_ascii_ack(raw),
        b'i' => parse_ascii_identify(raw),
        b'e' => parse_ascii_error(raw),
        b'f' => parse_ascii_filter_ack(raw),
        b'y' => parse_ascii_fast_init_ack(raw),
        b'w' => parse_ascii_five_baud_ack(raw),
        b'r' => parse_ascii_analog_reading(raw),
        b @ (PROTO_ISO9141 | PROTO_ISO14230 | PROTO_CAN | PROTO_ISO15765) => parse_binary(raw, b),
        other => Err(ParseError::UnknownDiscriminator(other)),
    }
}

fn parse_ascii_analog_reading(raw: &[u8]) -> Result<(usize, TactrixFrame), ParseError> {
    let lf = raw
        .iter()
        .position(|&b| b == b'\n')
        .ok_or(ParseError::NeedMoreData)?;
    let line = std::str::from_utf8(&raw[..lf]).map_err(|_| ParseError::InvalidUtf8)?;
    let trimmed = line.trim_end_matches('\r').trim_end();
    let body = trimmed.strip_prefix("arr").unwrap_or(trimmed).trim_start();
    let mut parts = body.split_ascii_whitespace();
    let pin = parts.next().and_then(|s| s.parse::<u8>().ok()).unwrap_or(0);
    let millivolts = parts
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    Ok((lf + 1, TactrixFrame::AnalogReading { pin, millivolts }))
}

fn parse_ascii_fast_init_ack(raw: &[u8]) -> Result<(usize, TactrixFrame), ParseError> {
    let lf = raw
        .iter()
        .position(|&b| b == b'\n')
        .ok_or(ParseError::NeedMoreData)?;
    let line = std::str::from_utf8(&raw[..lf]).map_err(|_| ParseError::InvalidUtf8)?;
    let trimmed = line.trim_end_matches('\r').trim_end();
    let body = trimmed.strip_prefix("ary").unwrap_or(trimmed);
    // `ary<channel> <len>` — channel digit immediately follows `ary`, then a
    // space, then the length.
    let mut chars = body.trim_start().split_ascii_whitespace();
    let channel = chars.next().and_then(|s| s.parse::<u8>().ok()).unwrap_or(0);
    let len = chars
        .next()
        .and_then(|s| s.parse::<u32>().ok())
        .unwrap_or(0);
    Ok((lf + 1, TactrixFrame::FastInitAck { channel, len }))
}

fn parse_ascii_five_baud_ack(raw: &[u8]) -> Result<(usize, TactrixFrame), ParseError> {
    let lf = raw
        .iter()
        .position(|&b| b == b'\n')
        .ok_or(ParseError::NeedMoreData)?;
    let line = std::str::from_utf8(&raw[..lf]).map_err(|_| ParseError::InvalidUtf8)?;
    let trimmed = line.trim_end_matches('\r').trim_end();
    let body = trimmed.strip_prefix("arw").unwrap_or(trimmed);
    // `arw<channel> <key1> <key2>` — channel digit immediately follows `arw`,
    // then the two key bytes in decimal.  An optional trailing sequence
    // number may be present; ignore it.
    let mut chars = body.trim_start().split_ascii_whitespace();
    let channel = chars.next().and_then(|s| s.parse::<u8>().ok()).unwrap_or(0);
    let key1 = chars.next().and_then(|s| s.parse::<u8>().ok()).unwrap_or(0);
    let key2 = chars.next().and_then(|s| s.parse::<u8>().ok()).unwrap_or(0);
    Ok((
        lf + 1,
        TactrixFrame::FiveBaudAck {
            channel,
            key1,
            key2,
        },
    ))
}

fn parse_ascii_error(raw: &[u8]) -> Result<(usize, TactrixFrame), ParseError> {
    let lf = raw
        .iter()
        .position(|&b| b == b'\n')
        .ok_or(ParseError::NeedMoreData)?;
    let line = std::str::from_utf8(&raw[..lf]).map_err(|_| ParseError::InvalidUtf8)?;
    let trimmed = line.trim_end_matches('\r').trim_end();
    let info = trimmed
        .strip_prefix("are")
        .unwrap_or(trimmed)
        .trim()
        .to_string();
    Ok((lf + 1, TactrixFrame::Error { info }))
}

fn parse_ascii_filter_ack(raw: &[u8]) -> Result<(usize, TactrixFrame), ParseError> {
    let lf = raw
        .iter()
        .position(|&b| b == b'\n')
        .ok_or(ParseError::NeedMoreData)?;
    let line = std::str::from_utf8(&raw[..lf]).map_err(|_| ParseError::InvalidUtf8)?;
    let trimmed = line.trim_end_matches('\r').trim_end();
    let body = trimmed.strip_prefix("arf").unwrap_or(trimmed).trim();
    let id = body.parse::<u32>().unwrap_or(0);
    Ok((lf + 1, TactrixFrame::FilterAck { id }))
}

fn parse_ascii_ack(raw: &[u8]) -> Result<(usize, TactrixFrame), ParseError> {
    let lf = raw
        .iter()
        .position(|&b| b == b'\n')
        .ok_or(ParseError::NeedMoreData)?;
    let line = std::str::from_utf8(&raw[..lf]).map_err(|_| ParseError::InvalidUtf8)?;
    let trimmed = line.trim_end_matches('\r');
    let after = trimmed.strip_prefix("aro").unwrap_or("");
    let channel = if after.is_empty() {
        None
    } else {
        after.parse::<u8>().ok()
    };
    Ok((lf + 1, TactrixFrame::Ack { channel }))
}

fn parse_ascii_identify(raw: &[u8]) -> Result<(usize, TactrixFrame), ParseError> {
    let lf = raw
        .iter()
        .position(|&b| b == b'\n')
        .ok_or(ParseError::NeedMoreData)?;
    let line = std::str::from_utf8(&raw[..lf]).map_err(|_| ParseError::InvalidUtf8)?;
    let trimmed = line.trim_end_matches('\r').trim_end();
    let info = trimmed
        .strip_prefix("ari")
        .unwrap_or(trimmed)
        .trim()
        .to_string();
    Ok((lf + 1, TactrixFrame::Identify { info }))
}

// Binary layout: `'a' 'r' <proto> <len> <kind> <data: len-1 bytes>`.
//
// For CAN / ISO15765 the first 4 bytes of `data` are a big-endian timestamp
// in microseconds; user payload follows.  For K-line (ISO9141 / ISO14230)
// the firmware does not insert a timestamp — payload begins immediately
// after `kind`.
fn parse_binary(raw: &[u8], proto_byte: u8) -> Result<(usize, TactrixFrame), ParseError> {
    if raw.len() < 4 {
        return Err(ParseError::NeedMoreData);
    }
    let len = raw[3] as usize;
    if len < 1 {
        return Err(ParseError::InvalidLen);
    }
    let total = 4 + len;
    if raw.len() < total {
        return Err(ParseError::NeedMoreData);
    }
    let kind = PacketKind::from_byte(raw[4]);

    let is_can = matches!(proto_byte, PROTO_CAN | PROTO_ISO15765);
    let (timestamp_us, payload) = if is_can {
        if len < 5 {
            return Err(ParseError::InvalidLen);
        }
        let ts = u32::from_be_bytes([raw[5], raw[6], raw[7], raw[8]]);
        (ts, raw[9..total].to_vec())
    } else {
        (0u32, raw[5..total].to_vec())
    };

    Ok((
        total,
        TactrixFrame::Data {
            protocol_byte: proto_byte,
            kind,
            timestamp_us,
            payload,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_ack() {
        let raw = b"aro\r\n";
        let (consumed, frame) = parse_frame(raw).unwrap();
        assert_eq!(consumed, 5);
        assert_eq!(frame, TactrixFrame::Ack { channel: None });
    }

    #[test]
    fn parses_ack_with_channel() {
        let raw = b"aro3\r\n";
        let (consumed, frame) = parse_frame(raw).unwrap();
        assert_eq!(consumed, 6);
        assert_eq!(frame, TactrixFrame::Ack { channel: Some(3) });
    }

    #[test]
    fn parses_identify() {
        let raw = b"ari OpenPort 2.0 v1.30\r\n";
        let (consumed, frame) = parse_frame(raw).unwrap();
        assert_eq!(consumed, raw.len());
        assert_eq!(
            frame,
            TactrixFrame::Identify {
                info: "OpenPort 2.0 v1.30".into()
            }
        );
    }

    #[test]
    fn parses_k_line_norm_msg_without_timestamp() {
        let raw = &[b'a', b'r', 0x33, 0x06, 0x00, 0x80, 0xF0, 0x10, 0x01, 0xFF];
        let (consumed, frame) = parse_frame(raw).unwrap();
        assert_eq!(consumed, raw.len());
        match frame {
            TactrixFrame::Data {
                protocol_byte,
                kind,
                timestamp_us,
                payload,
            } => {
                assert_eq!(protocol_byte, 0x33);
                assert_eq!(kind, PacketKind::Normal);
                assert_eq!(timestamp_us, 0);
                assert_eq!(payload, vec![0x80, 0xF0, 0x10, 0x01, 0xFF]);
            }
            other => panic!("expected Data, got {other:?}"),
        }
    }

    #[test]
    fn parses_can_norm_msg_with_timestamp() {
        let raw = &[
            b'a', b'r', 0x35, 0x0A, 0x00, 0x00, 0x01, 0x02, 0x03, 0x80, 0xF0, 0x10, 0x01, 0xFF,
        ];
        let (consumed, frame) = parse_frame(raw).unwrap();
        assert_eq!(consumed, raw.len());
        match frame {
            TactrixFrame::Data {
                protocol_byte,
                timestamp_us,
                payload,
                ..
            } => {
                assert_eq!(protocol_byte, 0x35);
                assert_eq!(timestamp_us, 0x00010203);
                assert_eq!(payload, vec![0x80, 0xF0, 0x10, 0x01, 0xFF]);
            }
            other => panic!("expected Data, got {other:?}"),
        }
    }

    #[test]
    fn parses_k_line_rx_end_no_payload() {
        let raw = &[b'a', b'r', 0x33, 0x01, 0x40];
        let (consumed, frame) = parse_frame(raw).unwrap();
        assert_eq!(consumed, raw.len());
        match frame {
            TactrixFrame::Data {
                kind: PacketKind::RxEnd,
                payload,
                ..
            } => {
                assert!(payload.is_empty());
            }
            other => panic!("expected RxEnd, got {other:?}"),
        }
    }

    #[test]
    fn need_more_data_when_incomplete() {
        assert_eq!(parse_frame(b"ar").unwrap_err(), ParseError::NeedMoreData);
        assert_eq!(parse_frame(b"aro").unwrap_err(), ParseError::NeedMoreData);
        assert_eq!(parse_frame(b"aro\r").unwrap_err(), ParseError::NeedMoreData);
        let partial = &[b'a', b'r', 0x34, 0x0A, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(parse_frame(partial).unwrap_err(), ParseError::NeedMoreData);
    }

    #[test]
    fn bad_start_marker() {
        assert_eq!(
            parse_frame(b"xx\r\n").unwrap_err(),
            ParseError::BadStartMarker
        );
    }

    #[test]
    fn unknown_discriminator() {
        assert_eq!(
            parse_frame(b"arX\r\n").unwrap_err(),
            ParseError::UnknownDiscriminator(b'X'),
        );
    }

    #[test]
    fn parses_error_frame() {
        let raw = b"are\r\n";
        let (consumed, frame) = parse_frame(raw).unwrap();
        assert_eq!(consumed, 5);
        assert_eq!(
            frame,
            TactrixFrame::Error {
                info: String::new()
            }
        );
    }

    #[test]
    fn parses_error_with_info() {
        let raw = b"are bad command\r\n";
        let (consumed, frame) = parse_frame(raw).unwrap();
        assert_eq!(consumed, raw.len());
        assert_eq!(
            frame,
            TactrixFrame::Error {
                info: "bad command".into()
            }
        );
    }

    #[test]
    fn invalid_len_too_short() {
        let raw = &[b'a', b'r', 0x34, 0x00];
        assert_eq!(parse_frame(raw).unwrap_err(), ParseError::InvalidLen);
    }

    #[test]
    fn can_requires_len_at_least_5() {
        let raw = &[b'a', b'r', 0x35, 0x02, 0x00, 0xAA];
        assert_eq!(parse_frame(raw).unwrap_err(), ParseError::InvalidLen);
    }

    #[test]
    fn multiple_frames_back_to_back() {
        let mut raw = Vec::new();
        raw.extend_from_slice(b"aro\r\n");
        raw.extend_from_slice(&[b'a', b'r', 0x34, 0x02, 0x00, 0xDE]);
        let (n1, f1) = parse_frame(&raw).unwrap();
        assert_eq!(f1, TactrixFrame::Ack { channel: None });
        let (n2, f2) = parse_frame(&raw[n1..]).unwrap();
        assert!(matches!(f2, TactrixFrame::Data { .. }));
        assert_eq!(n1 + n2, raw.len());
    }

    #[test]
    fn pkt_kind_from_byte_matches_known_constants() {
        assert_eq!(PacketKind::from_byte(0x00), PacketKind::Normal);
        assert_eq!(PacketKind::from_byte(0x40), PacketKind::RxEnd);
        assert_eq!(PacketKind::from_byte(0x10), PacketKind::TxDone);
        assert_eq!(PacketKind::from_byte(0x77), PacketKind::Other(0x77));
    }

    #[test]
    fn parses_analog_reading() {
        let raw = b"arr 16 13782\r\n";
        let (consumed, frame) = parse_frame(raw).unwrap();
        assert_eq!(consumed, raw.len());
        assert_eq!(
            frame,
            TactrixFrame::AnalogReading {
                pin: 16,
                millivolts: 13782
            }
        );
    }

    #[test]
    fn parses_fast_init_ack() {
        // Response to a successful `aty4 5 0\r\n<5 bytes>` on ISO14230:
        let raw = b"ary4 7\r\n";
        let (consumed, frame) = parse_frame(raw).unwrap();
        assert_eq!(consumed, raw.len());
        assert_eq!(frame, TactrixFrame::FastInitAck { channel: 4, len: 7 });
    }

    #[test]
    fn parses_five_baud_ack() {
        // Response to a successful `atw3 0\r\n` on a live MUT-II ECU:
        // `arw3 239 133` = keys EF 85 (the 0x55 sync byte is consumed by the
        // firmware).
        let raw = b"arw3 239 133\r\n";
        let (consumed, frame) = parse_frame(raw).unwrap();
        assert_eq!(consumed, raw.len());
        assert_eq!(
            frame,
            TactrixFrame::FiveBaudAck {
                channel: 3,
                key1: 0xEF,
                key2: 0x85,
            }
        );
    }

    #[test]
    fn parses_five_baud_ack_with_trailing_sequence() {
        // Some tools append a sequence number: `arw3 239 133 6` — the trailing
        // token must be ignored.
        let raw = b"arw3 239 133 6\r\n";
        let (consumed, frame) = parse_frame(raw).unwrap();
        assert_eq!(consumed, raw.len());
        assert_eq!(
            frame,
            TactrixFrame::FiveBaudAck {
                channel: 3,
                key1: 0xEF,
                key2: 0x85,
            }
        );
    }

    #[test]
    fn pkt_kind_strips_start_of_message_and_tx_done_status_bits() {
        // Observed on real Tactrix firmware when talking to a Honda CAN ECU:
        // the kind byte carries J2534 RxStatus flag bits in 0x02 / 0x08.
        // Both must be stripped to recover the canonical kind nibble.
        assert_eq!(PacketKind::from_byte(0x42), PacketKind::RxEnd);
        assert_eq!(PacketKind::from_byte(0x12), PacketKind::TxDone);
        assert_eq!(PacketKind::from_byte(0x18), PacketKind::TxDone);
        // 0x44 RxEndExtended must NOT be confused with 0x40 RxEnd — the 0x04
        // bit (RX_BREAK) is load-bearing, not a status flag.
        assert_eq!(PacketKind::from_byte(0x44), PacketKind::RxEndExtended);
        assert_eq!(PacketKind::from_byte(0x46), PacketKind::RxEndExtended);
    }
}
