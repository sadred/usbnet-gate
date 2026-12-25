//! USB/IP (Linux kernel `usbip` protokolü) tel kodeği — yalnız ihtiyacımız olan kadar.
//!
//! Akış: `OP_REQ_DEVLIST` → `OP_REP_DEVLIST`, `OP_REQ_IMPORT` → `OP_REP_IMPORT`,
//! ardından iki yönlü `USBIP_CMD_SUBMIT` / `USBIP_RET_SUBMIT` (ve UNLINK) iletileri.
//! Tüm alanlar **büyük endian**.

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

pub const USBIP_VERSION: u16 = 0x0111;

pub const OP_REQ_DEVLIST: u16 = 0x8005;
pub const OP_REP_DEVLIST: u16 = 0x0005;
pub const OP_REQ_IMPORT: u16 = 0x8003;
pub const OP_REP_IMPORT: u16 = 0x0003;

pub const CMD_SUBMIT: u32 = 0x0000_0001;
pub const CMD_UNLINK: u32 = 0x0000_0002;
pub const RET_SUBMIT: u32 = 0x0000_0003;
pub const RET_UNLINK: u32 = 0x0000_0004;

/// `struct usbip_usb_device` — 312 bayt.
pub const DEV_RECORD_LEN: usize = 312;
/// URB başlığı — 48 bayt.
pub const URB_HEADER_LEN: usize = 48;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DevRecord {
    pub path: String,
    pub busid: String,
    pub busnum: u32,
    pub devnum: u32,
    pub speed: u32,
    pub id_vendor: u16,
    pub id_product: u16,
    pub bcd_device: u16,
    pub b_device_class: u8,
    pub b_device_subclass: u8,
    pub b_device_protocol: u8,
    pub b_configuration_value: u8,
    pub b_num_configurations: u8,
    pub b_num_interfaces: u8,
}

impl DevRecord {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = vec![0u8; DEV_RECORD_LEN];
        put_str(&mut v[0..256], &self.path);
        put_str(&mut v[256..288], &self.busid);
        v[288..292].copy_from_slice(&self.busnum.to_be_bytes());
        v[292..296].copy_from_slice(&self.devnum.to_be_bytes());
        v[296..300].copy_from_slice(&self.speed.to_be_bytes());
        v[300..302].copy_from_slice(&self.id_vendor.to_be_bytes());
        v[302..304].copy_from_slice(&self.id_product.to_be_bytes());
        v[304..306].copy_from_slice(&self.bcd_device.to_be_bytes());
        v[306] = self.b_device_class;
        v[307] = self.b_device_subclass;
        v[308] = self.b_device_protocol;
        v[309] = self.b_configuration_value;
        v[310] = self.b_num_configurations;
        v[311] = self.b_num_interfaces;
        v
    }

    pub fn decode(v: &[u8]) -> Result<Self> {
        if v.len() < DEV_RECORD_LEN {
            bail!("cihaz kaydı kısa: {}", v.len());
        }
        Ok(Self {
            path: get_str(&v[0..256]),
            busid: get_str(&v[256..288]),
            busnum: u32::from_be_bytes(v[288..292].try_into().unwrap()),
            devnum: u32::from_be_bytes(v[292..296].try_into().unwrap()),
            speed: u32::from_be_bytes(v[296..300].try_into().unwrap()),
            id_vendor: u16::from_be_bytes(v[300..302].try_into().unwrap()),
            id_product: u16::from_be_bytes(v[302..304].try_into().unwrap()),
            bcd_device: u16::from_be_bytes(v[304..306].try_into().unwrap()),
            b_device_class: v[306],
            b_device_subclass: v[307],
            b_device_protocol: v[308],
            b_configuration_value: v[309],
            b_num_configurations: v[310],
            b_num_interfaces: v[311],
        })
    }

    /// `devid` alanı: (busnum << 16) | devnum
    pub fn devid(&self) -> u32 {
        (self.busnum << 16) | (self.devnum & 0xffff)
    }

    pub fn short(&self) -> String {
        format!(
            "{} busid={} {:04x}:{:04x} sınıf={:02x}/{:02x}/{:02x}",
            self.path, self.busid, self.id_vendor, self.id_product, self.b_device_class,
            self.b_device_subclass, self.b_device_protocol
        )
    }
}

fn put_str(dst: &mut [u8], s: &str) {
    let b = s.as_bytes();
    let n = b.len().min(dst.len() - 1);
    dst[..n].copy_from_slice(&b[..n]);
}

fn get_str(src: &[u8]) -> String {
    let end = src.iter().position(|&c| c == 0).unwrap_or(src.len());
    String::from_utf8_lossy(&src[..end]).to_string()
}

pub fn op_common(code: u16, status: u32) -> [u8; 8] {
    let mut h = [0u8; 8];
    h[0..2].copy_from_slice(&USBIP_VERSION.to_be_bytes());
    h[2..4].copy_from_slice(&code.to_be_bytes());
    h[4..8].copy_from_slice(&status.to_be_bytes());
    h
}

pub async fn read_op_common<R: AsyncRead + Unpin>(r: &mut R) -> Result<(u16, u32)> {
    let mut h = [0u8; 8];
    r.read_exact(&mut h).await?;
    let version = u16::from_be_bytes([h[0], h[1]]);
    let code = u16::from_be_bytes([h[2], h[3]]);
    let status = u32::from_be_bytes([h[4], h[5], h[6], h[7]]);
    if version != USBIP_VERSION {
        bail!("usbip sürüm uyuşmazlığı: {version:#06x}");
    }
    Ok((code, status))
}

pub async fn write_devlist_reply<W: AsyncWrite + Unpin>(w: &mut W, devs: &[DevRecord]) -> Result<()> {
    w.write_all(&op_common(OP_REP_DEVLIST, 0)).await?;
    w.write_all(&(devs.len() as u32).to_be_bytes()).await?;
    for d in devs {
        w.write_all(&d.encode()).await?;
    }
    w.flush().await?;
    Ok(())
}

pub async fn read_devlist_reply<R: AsyncRead + Unpin>(r: &mut R) -> Result<Vec<DevRecord>> {
    let mut n = [0u8; 4];
    r.read_exact(&mut n).await?;
    let count = u32::from_be_bytes(n) as usize;
    if count > 256 {
        bail!("saçma cihaz sayısı: {count}");
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let mut rec = vec![0u8; DEV_RECORD_LEN];
        r.read_exact(&mut rec).await?;
        out.push(DevRecord::decode(&rec)?);
    }
    Ok(out)
}

pub async fn write_import_reply<W: AsyncWrite + Unpin>(w: &mut W, dev: &DevRecord) -> Result<()> {
    w.write_all(&op_common(OP_REP_IMPORT, 0)).await?;
    w.write_all(&dev.encode()).await?;
    w.flush().await?;
    Ok(())
}

pub async fn read_import_reply<R: AsyncRead + Unpin>(r: &mut R) -> Result<DevRecord> {
    let mut rec = vec![0u8; DEV_RECORD_LEN];
    r.read_exact(&mut rec).await?;
    DevRecord::decode(&rec)
}

// ---------------------------------------------------------------------------
// URB iletileri (test ve sahte cihaz için)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub struct SubmitHeader {
    pub command: u32,
    pub seqnum: u32,
    pub devid: u32,
    pub direction: u32, // 0 OUT (host→device), 1 IN
    pub ep: u32,
    pub transfer_flags: u32,
    pub transfer_buffer_length: i32,
    pub start_frame: i32,
    pub number_of_packets: i32,
    pub interval: i32,
    pub setup: [u8; 8],
}

pub fn encode_submit(h: &SubmitHeader) -> Vec<u8> {
    let mut v = Vec::with_capacity(URB_HEADER_LEN);
    for x in [
        h.command, h.seqnum, h.devid, h.direction, h.ep, h.transfer_flags,
        h.transfer_buffer_length as u32, h.start_frame as u32, h.number_of_packets as u32,
        h.interval as u32,
    ] {
        v.extend_from_slice(&x.to_be_bytes());
    }
    v.extend_from_slice(&h.setup);
    v
}

pub fn decode_submit(v: &[u8]) -> Result<SubmitHeader> {
    if v.len() < URB_HEADER_LEN {
        bail!("URB başlığı kısa");
    }
    let g = |o: usize| u32::from_be_bytes(v[o..o + 4].try_into().unwrap());
    Ok(SubmitHeader {
        command: g(0),
        seqnum: g(4),
        devid: g(8),
        direction: g(12),
        ep: g(16),
        transfer_flags: g(20),
        transfer_buffer_length: g(24) as i32,
        start_frame: g(28) as i32,
        number_of_packets: g(32) as i32,
        interval: g(36) as i32,
        setup: v[40..48].try_into().unwrap(),
    })
}

/// `USBIP_RET_SUBMIT` başlığı (48 bayt) + IN verisi.
pub struct RetSubmit {
    pub seqnum: u32,
    pub devid: u32,
    pub direction: u32,
    pub ep: u32,
    pub status: i32,
    pub actual_length: i32,
    pub data: Vec<u8>,
}

impl RetSubmit {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(URB_HEADER_LEN + self.data.len());
        for x in [
            RET_SUBMIT,
            self.seqnum,
            self.devid,
            self.direction,
            self.ep,
            self.status as u32,
            self.actual_length as u32,
            0,
            self.ep, // number_of_packets (0 — izokron değil)
            0,
        ] {
            v.extend_from_slice(&x.to_be_bytes());
        }
        v.extend_from_slice(&[0u8; 8]);
        v.extend_from_slice(&self.data);
        v
    }
}

pub fn decode_ret_submit(v: &[u8]) -> Result<RetSubmit> {
    if v.len() < URB_HEADER_LEN {
        bail!("RET_SUBMIT başlığı kısa");
    }
    let g = |o: usize| u32::from_be_bytes(v[o..o + 4].try_into().unwrap());
    if g(0) != RET_SUBMIT {
        bail!("RET_SUBMIT beklendi, gelen komut {:#x}", g(0));
    }
    Ok(RetSubmit {
        seqnum: g(4),
        devid: g(8),
        direction: g(12),
        ep: g(16),
        status: g(20) as i32,
        actual_length: g(24) as i32,
        data: v[URB_HEADER_LEN..].to_vec(),
    })
}

/// Tam USB/IP iletisinin (başlık + veri) akıştan okunacak uzunluğunu hesaplar.
/// Relay tarafında parçalama yapmadığımız için yalnız testlerde kullanılır.
pub fn expected_message_len(command: u32, transfer_buffer_length: i32, _dir: u32) -> usize {
    match command {
        CMD_SUBMIT => URB_HEADER_LEN + transfer_buffer_length.max(0) as usize,
        RET_SUBMIT => URB_HEADER_LEN + transfer_buffer_length.max(0) as usize,
        CMD_UNLINK | RET_UNLINK => 48,
        _ => URB_HEADER_LEN,
    }
}

/// Sahte cihaz için GET_DESCRIPTOR (cihaz) yanıtı üretir.
pub fn device_descriptor(vid: u16, pid: u16) -> Vec<u8> {
    vec![
        18, 0x01, 0x00, 0x02, 0x00, 0x00, 0x00, 64, vid as u8, (vid >> 8) as u8, pid as u8,
        (pid >> 8) as u8, 0x00, 0x01, 1, 2, 3, 1,
    ]
}

/// Verilen `setup` paketini (bmRequestType, bRequest, wValue, wIndex, wLength) yorumlar.
pub fn setup_fields(setup: &[u8; 8]) -> (u8, u8, u16, u16, u16) {
    (
        setup[0],
        setup[1],
        u16::from_le_bytes([setup[2], setup[3]]),
        u16::from_le_bytes([setup[4], setup[5]]),
        u16::from_le_bytes([setup[6], setup[7]]),
    )
}

/// Belirli bir akıştan `n` bayt oku (yardımcı).
pub async fn read_n<R: AsyncRead + Unpin>(r: &mut R, n: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; n];
    r.read_exact(&mut buf).await.map_err(|e| anyhow!("okuma: {e}"))?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dev_record_roundtrip() {
        let d = DevRecord {
            path: "1-1.2".into(),
            busid: "1-1.2".into(),
            busnum: 1,
            devnum: 4,
            speed: 2,
            id_vendor: 0x0403,
            id_product: 0xfa21,
            bcd_device: 0x0100,
            b_device_class: 0,
            b_device_subclass: 0,
            b_device_protocol: 0,
            b_configuration_value: 1,
            b_num_configurations: 1,
            b_num_interfaces: 1,
        };
        let raw = d.encode();
        assert_eq!(raw.len(), 312);
        assert_eq!(DevRecord::decode(&raw).unwrap(), d);
        assert_eq!(d.devid(), (1 << 16) | 4);
    }

    #[test]
    fn submit_roundtrip() {
        let h = SubmitHeader {
            command: CMD_SUBMIT,
            seqnum: 42,
            devid: 0x10004,
            direction: 1,
            ep: 0,
            transfer_flags: 0,
            transfer_buffer_length: 18,
            start_frame: 0,
            number_of_packets: 0,
            interval: 0,
            setup: [0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 0x12, 0x00],
        };
        let raw = encode_submit(&h);
        assert_eq!(raw.len(), 48);
        let p = decode_submit(&raw).unwrap();
        assert_eq!(p.seqnum, 42);
        assert_eq!(p.devid, 0x10004);
        assert_eq!(p.setup[0], 0x80);
        let (bm, br, wv, _, wl) = setup_fields(&p.setup);
        assert_eq!((bm, br, wv, wl), (0x80, 6, 0x0100, 18));
    }

    #[test]
    fn ret_submit_roundtrip() {
        let r = RetSubmit { seqnum: 42, devid: 0x10004, direction: 1, ep: 0, status: 0, actual_length: 18, data: device_descriptor(0x0403, 0xfa21) };
        let raw = r.encode();
        let p = decode_ret_submit(&raw).unwrap();
        assert_eq!(p.seqnum, 42);
        assert_eq!(p.data.len(), 18);
        assert_eq!(p.actual_length, 18);
    }

    #[tokio::test]
    async fn devlist_stream() {
        let d = DevRecord {
            path: "1-1".into(), busid: "1-1".into(), busnum: 1, devnum: 2, speed: 2,
            id_vendor: 0x1234, id_product: 0x5678, bcd_device: 0x0100, b_device_class: 0,
            b_device_subclass: 0, b_device_protocol: 0, b_configuration_value: 1,
            b_num_configurations: 1, b_num_interfaces: 1,
        };
        let mut buf = Vec::new();
        write_devlist_reply(&mut buf, std::slice::from_ref(&d)).await.unwrap();
        assert_eq!(buf.len(), 8 + 4 + 312);
        let mut cur = std::io::Cursor::new(&buf);
        let (code, _) = read_op_common(&mut cur).await.unwrap();
        assert_eq!(code, OP_REP_DEVLIST);
        let devs = read_devlist_reply(&mut cur).await.unwrap();
        assert_eq!(devs, vec![d]);
    }
}
