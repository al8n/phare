//! Two-byte big-endian DNS stream framing for TCP, DoT, and DoQ (RFC 1035
//! §4.2.2, RFC 7766, RFC 9250).

use crate::{BufferTooSmallDetail, EncodeError, FrameError, TCP_FRAME_PREFIX_SIZE};
use core::fmt;

/// One complete length-prefixed DNS message extracted from a byte stream.
#[derive(Copy, Clone, Eq, PartialEq)]
pub struct CompleteFrame<'a> {
  payload: &'a [u8],
  consumed: usize,
}

impl<'a> CompleteFrame<'a> {
  /// Returns the DNS message octets (excluding the 2-byte length prefix).
  #[inline]
  pub const fn payload(&self) -> &'a [u8] {
    self.payload
  }

  /// Returns total stream bytes consumed (`2 + payload.len()`).
  #[inline]
  pub const fn consumed(&self) -> usize {
    self.consumed
  }
}

impl fmt::Debug for CompleteFrame<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("CompleteFrame")
      .field("payload_len", &self.payload.len())
      .field("consumed", &self.consumed)
      .finish()
  }
}

/// Incremental parse outcome returned by [`TcpFrame::try_parse`].
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub enum FrameStatus<'a> {
  /// Input buffer lacks bytes; at least `usize` total bytes (including the
  /// 2-byte prefix) are required to complete this frame.
  Incomplete(usize),
  /// One complete DNS message payload plus total bytes consumed.
  Complete(CompleteFrame<'a>),
}

/// Stateless codec for 2-byte big-endian length-prefixed DNS frames.
///
/// RFC 1035 §4.2.2: "The message is prefixed with a two byte length field which
/// gives the message length, excluding the two byte length field. This length
/// field allows the low-level processing to assemble a complete message before
/// beginning to parse it."
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct TcpFrame;

impl TcpFrame {
  /// Inspects the start of a TCP, DoT, or DoQ byte stream for a 2-byte
  /// big-endian length-prefixed DNS message.
  #[must_use]
  #[inline]
  pub fn try_parse(buf: &[u8]) -> FrameStatus<'_> {
    let Some(([hi, lo], rest)) = buf.split_first_chunk::<TCP_FRAME_PREFIX_SIZE>() else {
      return FrameStatus::Incomplete(TCP_FRAME_PREFIX_SIZE);
    };
    let payload_len = usize::from(u16::from_be_bytes([*hi, *lo]));
    let total = payload_len.saturating_add(TCP_FRAME_PREFIX_SIZE);
    match rest.get(..payload_len) {
      Some(payload) => FrameStatus::Complete(CompleteFrame {
        payload,
        consumed: total,
      }),
      None => FrameStatus::Incomplete(total),
    }
  }

  /// Encodes the 2-byte big-endian frame length prefix for `payload_len`.
  #[inline]
  pub fn prefix_bytes(payload_len: usize) -> Result<[u8; TCP_FRAME_PREFIX_SIZE], FrameError> {
    let Ok(len_u16) = u16::try_from(payload_len) else {
      return Err(FrameError::MessageTooLarge(payload_len));
    };
    Ok(len_u16.to_be_bytes())
  }

  /// Writes the 2-byte big-endian length prefix for `payload_len` into
  /// `out[..2]`, returning [`TCP_FRAME_PREFIX_SIZE`] (`2`).
  #[inline]
  pub fn encode_prefix(payload_len: usize, out: &mut [u8]) -> Result<usize, EncodeError> {
    let Ok(len_u16) = u16::try_from(payload_len) else {
      return Err(EncodeError::MessageTooLarge(payload_len));
    };
    let Some((prefix, _)) = out.split_first_chunk_mut::<TCP_FRAME_PREFIX_SIZE>() else {
      return Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
        TCP_FRAME_PREFIX_SIZE,
        out.len(),
      )));
    };
    *prefix = len_u16.to_be_bytes();
    Ok(TCP_FRAME_PREFIX_SIZE)
  }

  /// Reserves 2 prefix bytes in `out`, invokes `f` over `&mut out[2..]`
  /// returning message length `n`, writes the big-endian length `n` into
  /// `out[..2]`, and returns total framed bytes `2 + n`.
  ///
  /// Passing `&mut out[2..]` directly to a message encoder keeps DNS
  /// compression offsets naturally 0-based relative to the DNS header.
  #[inline]
  pub fn build_into<F>(out: &mut [u8], f: F) -> Result<usize, EncodeError>
  where
    F: FnOnce(&mut [u8]) -> Result<usize, EncodeError>,
  {
    let total_cap = out.len();
    let Some((prefix, body)) = out.split_first_chunk_mut::<TCP_FRAME_PREFIX_SIZE>() else {
      return Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
        TCP_FRAME_PREFIX_SIZE,
        total_cap,
      )));
    };
    let body_cap = body.len();
    let n = match f(body) {
      Ok(n) => n,
      Err(EncodeError::BufferTooSmall(detail)) => {
        return Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
          detail.needed().saturating_add(TCP_FRAME_PREFIX_SIZE),
          total_cap,
        )));
      }
      Err(err) => return Err(err),
    };
    let Ok(len_u16) = u16::try_from(n) else {
      return Err(EncodeError::MessageTooLarge(n));
    };
    if n > body_cap {
      return Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
        n.saturating_add(TCP_FRAME_PREFIX_SIZE),
        total_cap,
      )));
    }
    *prefix = len_u16.to_be_bytes();
    Ok(n.saturating_add(TCP_FRAME_PREFIX_SIZE))
  }
}

#[cfg(test)]
mod tests {
  use super::{FrameStatus, TcpFrame};
  use crate::{BufferTooSmallDetail, EncodeError, FrameError, HEADER_SIZE, Header, debug_probe};

  #[test]
  fn parse_incomplete_and_complete_frames() {
    assert_eq!(TcpFrame::try_parse(&[]), FrameStatus::Incomplete(2));
    assert_eq!(TcpFrame::try_parse(&[0x00]), FrameStatus::Incomplete(2));
    assert_eq!(
      TcpFrame::try_parse(&[0x00, 0x34, 0x12, 0x34]),
      FrameStatus::Incomplete(54)
    );

    // Zero-length frame is syntactically complete at the framing layer.
    match TcpFrame::try_parse(&[0x00, 0x00, 0xAA]) {
      FrameStatus::Complete(frame) => {
        assert_eq!(frame.payload(), &[]);
        assert_eq!(frame.consumed(), 2);
      }
      FrameStatus::Incomplete(need) => panic!("expected complete, got Incomplete({need})"),
    }

    // Binding vector V-M1 length prefix 0x0034 (52 bytes) + 52-byte payload + trailing byte.
    let mut stream = [0u8; 55];
    stream[0] = 0x00;
    stream[1] = 0x34;
    stream[2..14].copy_from_slice(&Header::query(0x1234).with_question_count(1).to_bytes());
    stream[54] = 0xFF;
    match TcpFrame::try_parse(&stream) {
      FrameStatus::Complete(frame) => {
        assert_eq!(frame.payload().len(), 52);
        assert_eq!(frame.consumed(), 54);
        assert_eq!(Header::try_parse(frame.payload()).unwrap().id(), 0x1234);
      }
      FrameStatus::Incomplete(need) => panic!("expected complete, got Incomplete({need})"),
    }
  }

  #[test]
  fn encode_prefix_and_build_into_roundtrip() {
    assert_eq!(TcpFrame::prefix_bytes(52), Ok([0x00, 0x34]));
    assert_eq!(
      TcpFrame::prefix_bytes(65_536),
      Err(FrameError::MessageTooLarge(65_536))
    );

    let mut out = [0u8; 32];
    assert_eq!(TcpFrame::encode_prefix(12, &mut out), Ok(2));
    assert_eq!(&out[..2], &[0x00, 0x0C]);

    let mut tiny = [0u8; 1];
    assert_eq!(
      TcpFrame::encode_prefix(12, &mut tiny),
      Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(2, 1)))
    );
    assert_eq!(
      TcpFrame::encode_prefix(65_536, &mut out),
      Err(EncodeError::MessageTooLarge(65_536))
    );

    let framed_len = TcpFrame::build_into(&mut out, |body| Header::query(0xCAFE).write_into(body))
      .expect("fits in 32 bytes");
    assert_eq!(framed_len, 2 + HEADER_SIZE);
    match TcpFrame::try_parse(&out[..framed_len]) {
      FrameStatus::Complete(frame) => {
        assert_eq!(frame.consumed(), framed_len);
        assert_eq!(Header::try_parse(frame.payload()).unwrap().id(), 0xCAFE);
      }
      FrameStatus::Incomplete(need) => panic!("expected complete, got Incomplete({need})"),
    }

    // Broken closure claiming more bytes than body capacity is caught cleanly.
    let mut small = [0u8; 8];
    assert_eq!(
      TcpFrame::build_into(&mut small, |_| Ok(10)),
      Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
        12, 8
      )))
    );

    // Callback BufferTooSmall is translated to total frame capacity so retry succeeds.
    let mut exact_header = [0u8; HEADER_SIZE];
    assert_eq!(
      TcpFrame::build_into(&mut exact_header, |body| Header::new().write_into(body)),
      Err(EncodeError::BufferTooSmall(BufferTooSmallDetail::new(
        HEADER_SIZE + 2,
        HEADER_SIZE,
      )))
    );
    let mut framed_header = [0u8; HEADER_SIZE + 2];
    assert_eq!(
      TcpFrame::build_into(&mut framed_header, |body| Header::new().write_into(body)),
      Ok(HEADER_SIZE + 2)
    );
    assert_eq!(
      TcpFrame::build_into(&mut framed_header, |_| Err(EncodeError::MessageTooLarge(
        70_000
      ))),
      Err(EncodeError::MessageTooLarge(70_000))
    );
  }

  #[test]
  fn complete_frame_debug_redacts_payload_bytes() {
    let raw = b"\x00\x0eSECRET-PAYLOAD";
    let FrameStatus::Complete(frame) = TcpFrame::try_parse(raw) else {
      panic!("expected complete frame");
    };
    debug_probe::assert_withholds_all(&frame, raw, &["SECRET-PAYLOAD"]);
  }
}
