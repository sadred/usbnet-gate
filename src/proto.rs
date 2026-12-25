//! usbnet-gate — tel protokolü.
//!
//! İki katman:
//!  1. El sıkışma (metin, satır tabanlı, opsiyonel TLS üzerinde):
//!       C: `UNGATE 1`
//!       S: `OK <device-b64> <flags> <challenge-hex>`   flags: A=auth, Z=compress, T=compress-type(1|2)
//!       C: `AUTH <hmac-hex>`        (yalnız A bayrağı varsa; HMAC-SHA256(parola, challenge))
//!       S: `OK` | `ERR <sebep>`
//!     (auth yoksa AUTH satırı atlanır.)
//!  2. Veri katmanı — çerçeve:
//!       magic "UNF1" | kind u8 | flags u8 | rsv u16 | seq u32 | len u32 | crc32(payload) u32 | payload
//!     flags: bit0 = sıkıştırılmış, bit1..2 = 0 zlib / 1 lz4.
//!     payload: USB/IP PDU baytları (CMD_SUBMIT / RET_SUBMIT / CMD_UNLINK / RET_UNLINK).

use anyhow::{anyhow, bail, Result};
use hmac::{Hmac, Mac};
use sha2::Sha256;
use std::io::Write;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const FRAME_MAGIC: &[u8; 4] = b"UNF1";
pub const FRAME_HEADER_LEN: usize = 20;
pub const MAX_FRAME_PAYLOAD: usize = 8 * 1024 * 1024;

pub const KIND_SUBMIT: u8 = 1; // CMD/RET_SUBMIT gövdesi
pub const KIND_UNLINK: u8 = 2; // CMD/RET_UNLINK gövdesi
pub const KIND_PING: u8 = 3;
pub const KIND_PONG: u8 = 4;
pub const KIND_BYE: u8 = 5;
pub const KIND_DEV: u8 = 6; // cihaz tanımı (JSON)

pub const FLAG_COMPRESSED: u8 = 0x01;
pub const FLAG_COMP_LZ4: u8 = 0x02;

#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub struct Flags {
    pub auth: bool,
    pub compress: bool,
    pub compress_type: u8, // 0 yok, 1 zlib, 2 lz4
}

impl Flags {
    pub fn to_wire(&self) -> String {
        let mut s = String::new();
        if self.auth {
            s.push('A');
        }
        if self.compress {
            s.push('Z');
        }
        let t = if self.compress { self.compress_type } else { 0 };
        format!("{},{},{}", if s.is_empty() { "-".into() } else { s }, if self.compress { 1 } else { 0 }, t)
    }
    pub fn from_wire(w: &str) -> Result<Flags> {
        let p: Vec<&str> = w.split(',').collect();
        if p.len() != 3 {
            bail!("bozuk flags: {w}");
        }
        Ok(Flags {
            auth: p[0].contains('A'),
            compress: p[1] == "1",
            compress_type: p[2].parse().unwrap_or(0),
        })
    }
}

#[derive(Debug, Clone)]
pub struct Frame {
    pub kind: u8,
    pub flags: u8,
    pub seq: u32,
    pub payload: Vec<u8>,
}

pub fn hmac_hex(password: &str, challenge: &[u8]) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(password.as_bytes()).expect("hmac");
    mac.update(challenge);
    hex::encode(mac.finalize().into_bytes())
}

/// Ham (sıkıştırılmamış) çerçeve gövdesi: başlık + payload.
pub fn encode_frame(f: &Frame) -> Vec<u8> {
    let crc = crc32fast::hash(&f.payload);
    let mut out = Vec::with_capacity(FRAME_HEADER_LEN + f.payload.len());
    out.extend_from_slice(FRAME_MAGIC);
    out.push(f.kind);
    out.push(f.flags);
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&f.seq.to_le_bytes());
    out.extend_from_slice(&(f.payload.len() as u32).to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&f.payload);
    out
}

pub struct FrameDecoder {
    buf: Vec<u8>,
}

impl Default for FrameDecoder {
    fn default() -> Self {
        Self { buf: Vec::new() }
    }
}

impl FrameDecoder {
    pub fn push(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    /// Tampondaki tamamlanmış çerçeveleri döndürür; yarım çerçeve tamponda kalır.
    pub fn take_frames(&mut self) -> Result<Vec<Frame>> {
        let mut out = Vec::new();
        loop {
            if self.buf.len() < FRAME_HEADER_LEN {
                break;
            }
            if &self.buf[..4] != FRAME_MAGIC {
                bail!("çerçeve sihri bozuk");
            }
            let kind = self.buf[4];
            let flags = self.buf[5];
            let seq = u32::from_le_bytes(self.buf[8..12].try_into().unwrap());
            let len = u32::from_le_bytes(self.buf[12..16].try_into().unwrap()) as usize;
            let crc = u32::from_le_bytes(self.buf[16..20].try_into().unwrap());
            if len > MAX_FRAME_PAYLOAD {
                bail!("çerçeve çok büyük: {len}");
            }
            if self.buf.len() < FRAME_HEADER_LEN + len {
                break;
            }
            let payload = self.buf[FRAME_HEADER_LEN..FRAME_HEADER_LEN + len].to_vec();
            if crc32fast::hash(&payload) != crc {
                bail!("çerçeve CRC hatası");
            }
            self.buf.drain(..FRAME_HEADER_LEN + len);
            out.push(Frame { kind, flags, seq, payload });
        }
        Ok(out)
    }
}

/// Sıkıştırma/sıkıştırma açma — bayrak değerine göre.
pub fn compress_payload(flags: &Flags, data: &[u8]) -> (u8, Vec<u8>) {
    if !flags.compress || data.len() < 64 {
        return (0, data.to_vec());
    }
    match flags.compress_type {
        2 => {
            let mut enc = lz4_flex::frame::FrameEncoder::new(Vec::new());
            if enc.write_all(data).is_err() {
                return (0, data.to_vec());
            }
            let v = enc.finish().unwrap_or_default();
            if v.is_empty() || v.len() >= data.len() {
                (0, data.to_vec())
            } else {
                (FLAG_COMPRESSED | FLAG_COMP_LZ4, v)
            }
        }
        _ => {
            let mut enc = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::new(6));
            if enc.write_all(data).is_err() {
                return (0, data.to_vec());
            }
            let v = enc.finish().unwrap_or_default();
            if v.is_empty() || v.len() >= data.len() {
                (0, data.to_vec())
            } else {
                (FLAG_COMPRESSED, v)
            }
        }
    }
}

pub fn decompress_payload(flags: u8, data: &[u8]) -> Result<Vec<u8>> {
    if flags & FLAG_COMPRESSED == 0 {
        return Ok(data.to_vec());
    }
    if flags & FLAG_COMP_LZ4 != 0 {
        let mut out = Vec::new();
        let mut dec = lz4_flex::frame::FrameDecoder::new(data);
        std::io::Read::read_to_end(&mut dec, &mut out).map_err(|e| anyhow!("lz4 açma: {e}"))?;
        Ok(out)
    } else {
        let mut out = Vec::new();
        let mut dec = flate2::read::ZlibDecoder::new(data);
        std::io::Read::read_to_end(&mut dec, &mut out).map_err(|e| anyhow!("zlib açma: {e}"))?;
        Ok(out)
    }
}

// ---------------------------------------------------------------------------
// Satır tabanlı el sıkışma yardımcıları
// ---------------------------------------------------------------------------

pub async fn read_line<R: AsyncRead + Unpin>(r: &mut R) -> Result<String> {
    let mut buf = Vec::new();
    let mut b = [0u8; 1];
    loop {
        let n = r.read(&mut b).await?;
        if n == 0 {
            if buf.is_empty() {
                bail!("bağlantı kapandı");
            }
            break;
        }
        if b[0] == b'\n' {
            break;
        }
        buf.push(b[0]);
        if buf.len() > 8192 {
            bail!("el sıkışma satırı çok uzun");
        }
    }
    Ok(String::from_utf8_lossy(&buf).trim_end_matches('\r').to_string())
}

pub async fn write_line<W: AsyncWrite + Unpin>(w: &mut W, line: &str) -> Result<()> {
    w.write_all(line.as_bytes()).await?;
    w.write_all(b"\n").await?;
    w.flush().await?;
    Ok(())
}

/// Sunucu el sıkışması: istemcinin `UNGATE 1` satırını okur, parametreleri yollar.
pub async fn server_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    device_desc: &str,
    flags: &Flags,
    password: Option<&str>,
) -> Result<()> {
    let hello = read_line(s).await?;
    if hello.trim() != "UNGATE 1" {
        bail!("bilinmeyen protokol: {hello:?}");
    }
    let desc_b64 = base64_encode(device_desc.as_bytes());
    let mut challenge = [0u8; 16];
    if flags.auth {
        rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut challenge);
    }
    write_line(
        s,
        &format!(
            "OK {} {} {}",
            desc_b64,
            flags.to_wire(),
            if flags.auth { hex::encode(challenge) } else { "-".into() }
        ),
    )
    .await?;
    if flags.auth {
        let line = read_line(s).await?;
        let got = line.strip_prefix("AUTH ").ok_or_else(|| anyhow!("AUTH beklendi: {line:?}"))?;
        let pw = password.ok_or_else(|| anyhow!("auth açık ama parola yok"))?;
        let want = hmac_hex(pw, &challenge);
        if !constant_eq(got.as_bytes(), want.as_bytes()) {
            write_line(s, "ERR parola").await?;
            bail!("kimlik doğrulama başarısız");
        }
        write_line(s, "OK").await?;
    }
    Ok(())
}

/// İstemci el sıkışması: `UNGATE 1` yollar, sunucu yanıtını okur, gerekirse parolayla yanıtlar.
pub async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    s: &mut S,
    password: Option<&str>,
) -> Result<(String, Flags)> {
    write_line(s, "UNGATE 1").await?;
    let line = read_line(s).await?;
    let rest = line.strip_prefix("OK ").ok_or_else(|| anyhow!("sunucu reddetti: {line}"))?;
    let parts: Vec<&str> = rest.split(' ').collect();
    if parts.len() < 3 {
        bail!("bozuk OK satırı: {line}");
    }
    let desc = String::from_utf8(base64_decode(parts[0])?)?;
    let flags = Flags::from_wire(parts[1])?;
    if flags.auth {
        let pw = password.ok_or_else(|| anyhow!("cihaz parola istiyor"))?;
        let challenge = hex::decode(parts[2]).map_err(|_| anyhow!("challenge hex"))?;
        write_line(s, &format!("AUTH {}", hmac_hex(pw, &challenge))).await?;
        let ans = read_line(s).await?;
        if ans.trim() != "OK" {
            bail!("kimlik doğrulama reddedildi: {ans}");
        }
    }
    Ok((desc, flags))
}

/// Sabit zamanlı karşılaştırma.
pub fn constant_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        d |= x ^ y;
    }
    d == 0
}

pub fn base64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for c in data.chunks(3) {
        let b = [c[0], *c.get(1).unwrap_or(&0), *c.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18 & 63) as usize] as char);
        out.push(T[(n >> 12 & 63) as usize] as char);
        out.push(if c.len() > 1 { T[(n >> 6 & 63) as usize] as char } else { '=' });
        out.push(if c.len() > 2 { T[(n & 63) as usize] as char } else { '=' });
    }
    out
}

pub fn base64_decode(s: &str) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits = 0u32;
    for ch in s.bytes() {
        let v = match ch {
            b'A'..=b'Z' => ch - b'A',
            b'a'..=b'z' => ch - b'a' + 26,
            b'0'..=b'9' => ch - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => continue,
            _ => bail!("base64 karakteri: {ch}"),
        };
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_roundtrip() {
        let f = Frame { kind: KIND_PING, flags: 0, seq: 7, payload: b"merhaba".to_vec() };
        let raw = encode_frame(&f);
        let mut d = FrameDecoder::default();
        d.push(&raw[..5]);
        assert!(d.take_frames().unwrap().is_empty());
        d.push(&raw[5..]);
        let v = d.take_frames().unwrap();
        assert_eq!(v.len(), 1);
        assert_eq!(v[0].payload, b"merhaba");
        assert_eq!(v[0].seq, 7);
    }

    #[test]
    fn frame_crc_rejects() {
        let f = Frame { kind: KIND_PING, flags: 0, seq: 1, payload: b"abc".to_vec() };
        let mut raw = encode_frame(&f);
        let n = raw.len();
        raw[n - 1] ^= 0xff;
        let mut d = FrameDecoder::default();
        d.push(&raw);
        assert!(d.take_frames().is_err());
    }

    #[test]
    fn zlib_and_lz4_roundtrip() {
        let data: Vec<u8> = (0..4096).map(|i| (i % 251) as u8).collect();
        for t in [1u8, 2u8] {
            let flags = Flags { auth: false, compress: true, compress_type: t };
            let (f, enc) = compress_payload(&flags, &data);
            assert_ne!(f, 0, "sıkışma etkin olmalı (tür {t})");
            let dec = decompress_payload(f, &enc).unwrap();
            assert_eq!(dec, data);
        }
    }

    #[test]
    fn small_payload_not_compressed() {
        let flags = Flags { auth: false, compress: true, compress_type: 1 };
        let (f, enc) = compress_payload(&flags, b"kisa");
        assert_eq!(f, 0);
        assert_eq!(enc, b"kisa");
    }

    #[test]
    fn b64_roundtrip() {
        for t in [&b"a"[..], b"ab", b"abc", b"abcd", b"\x00\xff\x10"] {
            assert_eq!(base64_decode(&base64_encode(t)).unwrap(), t);
        }
    }

    #[test]
    fn flags_wire() {
        let f = Flags { auth: true, compress: true, compress_type: 2 };
        let s = f.to_wire();
        assert_eq!(Flags::from_wire(&s).unwrap(), f);
        let n = Flags::default();
        assert_eq!(Flags::from_wire(&n.to_wire()).unwrap(), n);
    }

    #[tokio::test]
    async fn handshake_auth_ok_and_wrong() {
        // bellek içi çift yönlü kanal
        let (mut a, mut b) = tokio::io::duplex(4096);
        let flags = Flags { auth: true, compress: false, compress_type: 0 };
        let srv = tokio::spawn(async move {
            server_handshake(&mut b, "{\"id\":\"1-1\"}", &flags, Some("gizli")).await
        });
        let (desc, fl) = client_handshake(&mut a, Some("gizli")).await.unwrap();
        assert_eq!(desc, "{\"id\":\"1-1\"}");
        assert!(fl.auth);
        srv.await.unwrap().unwrap();

        let (mut a, mut b) = tokio::io::duplex(4096);
        let srv = tokio::spawn(async move {
            server_handshake(&mut b, "x", &flags, Some("gizli")).await
        });
        assert!(client_handshake(&mut a, Some("yanlis")).await.is_err());
        assert!(srv.await.unwrap().is_err());
    }
}
