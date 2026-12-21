//! VLESS `xtls-rprx-vision` flow: padded framing around the VLESS payload.
//!
//! This is a clean-room port of the publicly documented XTLS Vision framing
//! (padding command blocks + TLS record inspection to switch to direct copy),
//! implemented on top of our async byte streams with a shared filter state.

use crate::net::BoxStream;
use rand::Rng;
use std::io;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const FLOW_VISION: &str = "xtls-rprx-vision";

const COMMAND_PADDING_CONTINUE: u8 = 0x00;
const COMMAND_PADDING_END: u8 = 0x01;
const COMMAND_PADDING_DIRECT: u8 = 0x02;

const BUFFER_SIZE: i32 = 2048;
const MAX_VISION_CHUNK: usize = (BUFFER_SIZE as usize) - 21;
const SEED: [u32; 4] = [900, 500, 900, 256];

const TLS_CLIENT_HANDSHAKE_START: &[u8] = &[0x16, 0x03];
const TLS_SERVER_HANDSHAKE_START: &[u8] = &[0x16, 0x03, 0x03];
const TLS_APP_DATA_START: &[u8] = &[0x17, 0x03, 0x03];
const TLS13_SUPPORTED_VERSIONS: &[u8] = &[0x00, 0x2b, 0x00, 0x02, 0x03, 0x04];

/// Filter state shared between the upload and download directions of one peer.
struct FilterState {
    number_of_packet_to_filter: i32,
    enable_xtls: bool,
    is_tls12_or_above: bool,
    is_tls: bool,
    cipher: u16,
    remaining_server_hello: i32,
}

impl FilterState {
    fn new() -> Self {
        Self {
            number_of_packet_to_filter: 8,
            enable_xtls: false,
            is_tls12_or_above: false,
            is_tls: false,
            cipher: 0,
            remaining_server_hello: -1,
        }
    }

    fn filter_tls(&mut self, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        self.number_of_packet_to_filter -= 1;
        if data.len() >= 6 {
            if &data[..3] == TLS_SERVER_HANDSHAKE_START && data[5] == 0x02 {
                self.remaining_server_hello = u16::from_be_bytes([data[3], data[4]]) as i32 + 5;
                self.is_tls12_or_above = true;
                self.is_tls = true;
                if data.len() >= 79 && self.remaining_server_hello >= 79 {
                    let off = 44 + data[43] as usize;
                    if data.len() >= off + 2 {
                        self.cipher = u16::from_be_bytes([data[off], data[off + 1]]);
                    }
                }
            } else if &data[..2] == TLS_CLIENT_HANDSHAKE_START && data[5] == 0x01 {
                self.is_tls = true;
            }
        }
        if self.remaining_server_hello > 0 {
            let end = (self.remaining_server_hello as usize).min(data.len());
            self.remaining_server_hello -= data.len() as i32;
            if data[..end]
                .windows(TLS13_SUPPORTED_VERSIONS.len())
                .any(|w| w == TLS13_SUPPORTED_VERSIONS)
            {
                if matches!(self.cipher, 0x1301..=0x1304) {
                    self.enable_xtls = true;
                }
                self.number_of_packet_to_filter = 0;
            } else if self.remaining_server_hello <= 0 {
                self.number_of_packet_to_filter = 0;
            }
        }
    }
}

fn is_complete_record(data: &[u8]) -> bool {
    let mut i = 0;
    while i < data.len() {
        if i + 5 > data.len() || data[i] != 0x17 || data[i + 1] != 0x03 || data[i + 2] != 0x03 {
            return false;
        }
        let record_len = u16::from_be_bytes([data[i + 3], data[i + 4]]) as usize;
        if record_len == 0 || data.len() - (i + 5) < record_len {
            return false;
        }
        i += 5 + record_len;
    }
    true
}

struct PadArgs<'a> {
    content: &'a [u8],
    command: u8,
    uuid: &'a mut Option<[u8; 16]>,
    long_padding: bool,
}

fn xtls_padding(args: PadArgs<'_>) -> Vec<u8> {
    let content_len = args.content.len() as i32;
    let mut rng = rand::thread_rng();
    let mut pad: i32 = if content_len < SEED[0] as i32 && args.long_padding {
        rng.gen_range(0..SEED[1]) as i32 + SEED[2] as i32 - content_len
    } else {
        rng.gen_range(0..SEED[3]) as i32
    };
    pad = pad.min((BUFFER_SIZE - 21 - content_len).max(0)).max(0);
    let mut out = Vec::with_capacity(21 + args.content.len() + pad as usize);
    if let Some(uuid) = args.uuid.take() {
        out.extend_from_slice(&uuid);
    }
    out.push(args.command);
    out.extend_from_slice(&(args.content.len() as u16).to_be_bytes());
    out.extend_from_slice(&(pad as u16).to_be_bytes());
    out.extend_from_slice(args.content);
    out.resize(out.len() + pad as usize, 0);
    out
}

/// Per-direction reader state for unpadding.
struct ReaderState {
    remaining_command: i32,
    remaining_content: i32,
    remaining_padding: i32,
    current_command: i32,
    within_padding: bool,
    direct: bool,
    raw_buf: Vec<u8>,
}

impl ReaderState {
    fn new() -> Self {
        Self {
            remaining_command: -1,
            remaining_content: -1,
            remaining_padding: -1,
            current_command: 0,
            within_padding: true,
            direct: false,
            raw_buf: Vec::new(),
        }
    }

    fn unpad(&mut self, data: &[u8], viewer_uuid: &[u8; 16]) -> Vec<u8> {
        if self.remaining_command == -1
            && self.remaining_content == -1
            && self.remaining_padding == -1
        {
            if data.len() >= 21 && &data[..16] == viewer_uuid {
                self.remaining_command = 5;
                return self.unpad_inner(&data[16..]);
            }
            return data.to_vec();
        }
        self.unpad_inner(data)
    }

    fn unpad_inner(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(data.len());
        let mut cursor = 0usize;
        while cursor < data.len() {
            if self.remaining_command > 0 {
                let b = data[cursor] as i32;
                cursor += 1;
                match self.remaining_command {
                    5 => self.current_command = b,
                    4 => self.remaining_content = b << 8,
                    3 => self.remaining_content |= b,
                    2 => self.remaining_padding = b << 8,
                    1 => self.remaining_padding |= b,
                    _ => {}
                }
                self.remaining_command -= 1;
            } else if self.remaining_content > 0 {
                let n = (self.remaining_content as usize).min(data.len() - cursor);
                out.extend_from_slice(&data[cursor..cursor + n]);
                cursor += n;
                self.remaining_content -= n as i32;
            } else if self.remaining_padding > 0 {
                let n = (self.remaining_padding as usize).min(data.len() - cursor);
                cursor += n;
                self.remaining_padding -= n as i32;
            } else {
                // Should not happen, but avoid an infinite loop.
                break;
            }
            if self.remaining_command <= 0
                && self.remaining_content <= 0
                && self.remaining_padding <= 0
            {
                if self.current_command == COMMAND_PADDING_CONTINUE as i32 {
                    self.remaining_command = 5;
                } else {
                    self.remaining_command = -1;
                    self.remaining_content = -1;
                    self.remaining_padding = -1;
                    out.extend_from_slice(&data[cursor..]);
                    break;
                }
            }
        }
        out
    }

    fn update_mode(&mut self) {
        if self.remaining_content > 0 || self.remaining_padding > 0 || self.current_command == 0 {
            self.within_padding = true;
        } else if self.current_command == 1 {
            self.within_padding = false;
        } else if self.current_command == 2 {
            self.within_padding = false;
            self.direct = true;
        }
    }
}

/// Wrap a VLESS payload stream with the Vision framing.
///
/// * `viewer_uuid` — the user's 16-byte UUID (prefix of the first padded frame).
/// * `strip_response_header` — true on the client side: the first bytes read are the
///   VLESS response header (`version`, `addons_len`, addons...), which is consumed raw
///   before Vision unpadding starts.
pub fn wrap(stream: BoxStream, viewer_uuid: [u8; 16], strip_response_header: bool) -> BoxStream {
    let (app, bridge) = tokio::io::duplex(64 * 1024);
    let shared = Arc::new(Mutex::new(FilterState::new()));

    tokio::spawn(async move {
        let (mut app_r, mut app_w) = tokio::io::split(bridge);
        let (mut inner_r, mut inner_w) = tokio::io::split(stream);

        let up_shared = shared.clone();
        let upload = async move {
            let mut writer_is_padding = true;
            let mut write_direct = false;
            let mut write_uuid: Option<[u8; 16]> = Some(viewer_uuid);
            let mut buf = vec![0u8; MAX_VISION_CHUNK];
            loop {
                // Read up to one Vision chunk; small writes are forwarded immediately.
                let n = app_r.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let data = &buf[..n];
                if write_direct {
                    inner_w.write_all(data).await?;
                    inner_w.flush().await?;
                    continue;
                }
                {
                    let mut st = up_shared.lock().unwrap();
                    if st.number_of_packet_to_filter > 0 {
                        st.filter_tls(data);
                    }
                }
                if writer_is_padding {
                    let (is_tls, is_tls12, packets_left, enable_xtls) = {
                        let st = up_shared.lock().unwrap();
                        (
                            st.is_tls,
                            st.is_tls12_or_above,
                            st.number_of_packet_to_filter,
                            st.enable_xtls,
                        )
                    };
                    let is_complete_app_data = data.len() >= 6
                        && &data[..3] == TLS_APP_DATA_START
                        && is_complete_record(data);
                    let long_padding = is_tls;
                    let frame = if is_tls && is_complete_app_data {
                        let command = if enable_xtls {
                            write_direct = true;
                            COMMAND_PADDING_DIRECT
                        } else {
                            COMMAND_PADDING_END
                        };
                        writer_is_padding = false;
                        xtls_padding(PadArgs {
                            content: data,
                            command,
                            uuid: &mut write_uuid,
                            long_padding: true,
                        })
                    } else if !is_tls12 && packets_left <= 1 {
                        writer_is_padding = false;
                        xtls_padding(PadArgs {
                            content: data,
                            command: COMMAND_PADDING_END,
                            uuid: &mut write_uuid,
                            long_padding,
                        })
                    } else {
                        xtls_padding(PadArgs {
                            content: data,
                            command: COMMAND_PADDING_CONTINUE,
                            uuid: &mut write_uuid,
                            long_padding,
                        })
                    };
                    inner_w.write_all(&frame).await?;
                    inner_w.flush().await?;
                } else {
                    inner_w.write_all(data).await?;
                    inner_w.flush().await?;
                }
            }
            let _ = inner_w.shutdown().await;
            Ok::<(), io::Error>(())
        };

        let down_shared = shared.clone();
        let download = async move {
            if strip_response_header {
                let version = inner_r.read_u8().await?;
                if version != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("VLESS-сервер ответил несовместимой версией {version}"),
                    ));
                }
                let addons_len = inner_r.read_u8().await?;
                if addons_len > 0 {
                    let mut skip = vec![0u8; addons_len as usize];
                    inner_r.read_exact(&mut skip).await?;
                }
            }
            let mut reader = ReaderState::new();
            let mut buf = vec![0u8; 16 * 1024];
            loop {
                let n = inner_r.read(&mut buf).await?;
                if n == 0 {
                    break;
                }
                let data = &buf[..n];
                let filter_pending = { down_shared.lock().unwrap().number_of_packet_to_filter > 0 };
                if reader.direct || (!reader.within_padding && !filter_pending) {
                    app_w.write_all(data).await?;
                    app_w.flush().await?;
                    continue;
                }
                // The first Vision block begins with the 16-byte UUID + 5-byte header.
                // If we are in the initial state, accumulate raw bytes until 21 are available.
                let initial = reader.remaining_command == -1
                    && reader.remaining_content == -1
                    && reader.remaining_padding == -1;
                if initial && reader.raw_buf.len() + data.len() < 21 {
                    reader.raw_buf.extend_from_slice(data);
                    continue;
                }
                let owned;
                let input: &[u8] = if !reader.raw_buf.is_empty() {
                    owned = {
                        let mut c = std::mem::take(&mut reader.raw_buf);
                        c.extend_from_slice(data);
                        c
                    };
                    &owned
                } else {
                    data
                };
                let unpadded = reader.unpad(input, &viewer_uuid);
                reader.update_mode();
                if !unpadded.is_empty() {
                    {
                        let mut st = down_shared.lock().unwrap();
                        if st.number_of_packet_to_filter > 0 {
                            st.filter_tls(&unpadded);
                        }
                    }
                    app_w.write_all(&unpadded).await?;
                    app_w.flush().await?;
                }
            }
            let _ = app_w.shutdown().await;
            Ok::<(), io::Error>(())
        };

        let (up, down) = tokio::join!(upload, download);
        if let Err(e) = up {
            tracing::debug!("vision upload: {e}");
        }
        if let Err(e) = down {
            tracing::debug!("vision download: {e}");
        }
    });

    Box::new(app)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn padding_roundtrip_continue_blocks() {
        let uuid = [9u8; 16];
        let mut uuid_opt = Some(uuid);
        let mut r = ReaderState::new();
        let mut wire = Vec::new();
        for part in [
            b"hello ".as_slice(),
            b"vision ".as_slice(),
            b"world".as_slice(),
        ] {
            wire.extend_from_slice(&xtls_padding(PadArgs {
                content: part,
                command: COMMAND_PADDING_CONTINUE,
                uuid: &mut uuid_opt,
                long_padding: false,
            }));
        }
        // Feed the wire in awkward 7-byte chunks, mirroring the download loop.
        let mut out = Vec::new();
        for chunk in wire.chunks(7) {
            let mut raw = std::mem::take(&mut r.raw_buf);
            raw.extend_from_slice(chunk);
            let initial =
                r.remaining_command == -1 && r.remaining_content == -1 && r.remaining_padding == -1;
            if initial && raw.len() < 21 {
                r.raw_buf = raw;
                continue;
            }
            let unpadded = r.unpad(&raw, &uuid);
            r.update_mode();
            out.extend_from_slice(&unpadded);
        }
        assert_eq!(out, b"hello vision world");
    }

    #[test]
    fn padding_roundtrip_direct_switch() {
        let uuid = [5u8; 16];
        let mut uuid_opt = Some(uuid);
        let mut r = ReaderState::new();
        let app_record = [0x17, 0x03, 0x03, 0x00, 0x03, 1, 2, 3];
        let mut wire = xtls_padding(PadArgs {
            content: &app_record,
            command: COMMAND_PADDING_DIRECT,
            uuid: &mut uuid_opt,
            long_padding: false,
        });
        wire.extend_from_slice(b"raw-after-direct");
        let unpadded = r.unpad(&wire, &uuid);
        r.update_mode();
        // Trailing bytes in the same chunk after a DIRECT block are passed through raw.
        let mut expected = app_record.to_vec();
        expected.extend_from_slice(b"raw-after-direct");
        assert_eq!(unpadded, expected);
        assert!(r.direct);
        assert!(!r.within_padding);
    }

    #[test]
    fn complete_record_detection() {
        assert!(is_complete_record(&[0x17, 0x03, 0x03, 0, 2, 1, 2]));
        assert!(!is_complete_record(&[0x17, 0x03, 0x03, 0, 3, 1, 2]));
        assert!(!is_complete_record(b"GET / HTTP/1.1"));
    }
}
