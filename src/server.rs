//! Sunucu tarafı: cihazı paylaş (yerel USB/IP sunucusundan alıp kendi protokolümüzle sun).

use crate::proto::*;
use crate::tunnel::*;
use crate::usbip::*;
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::RwLock;

pub const DEFAULT_USBIP: &str = "127.0.0.1:3240";
pub const PORT_ENUM: u16 = 5473;
pub const PORT_DISCOVERY: u16 = 5474;
pub const PORT_DISCOVERY_REPLY: u16 = 5475;
pub const DISCOVERY_QUERY: &[u8] = b"USBNET? v1";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ShareInfo {
    pub name: String,
    pub busid: String,
    pub port: u16,
    pub desc: String,
    pub auth: bool,
    pub crypt: bool,
    /// 0 = yok, 1 = zlib (en iyi boyut), 2 = lz4 (en iyi hız)
    pub compress: u8,
}

#[derive(Clone, Debug)]
pub struct ShareCfg {
    pub info: ShareInfo,
    pub password: Option<String>,
    pub usbip: String,
}

impl ShareCfg {
    pub fn flags(&self) -> Flags {
        Flags {
            auth: self.password.is_some(),
            compress: self.info.compress > 0,
            compress_type: self.info.compress,
        }
    }
}

/// Yerel USB/IP sunucusundan (`usbipd-win` / Linux `usbipd`) cihaz listesi.
pub async fn usbip_list(usbip: &str) -> Result<Vec<DevRecord>> {
    let mut s = TcpStream::connect(usbip).await.with_context(|| format!("usbip sunucusuna bağlanılamadı: {usbip}"))?;
    s.write_all(&op_common(OP_REQ_DEVLIST, 0)).await?;
    s.flush().await?;
    let (code, status) = read_op_common(&mut s).await?;
    if code != OP_REP_DEVLIST || status != 0 {
        bail!("usbip DEVLIST yanıtı hatalı: kod={code:#06x} durum={status}");
    }
    read_devlist_reply(&mut s).await
}

/// Yerel USB/IP sunucusundan cihazı içe aktar (attach); dönen akış URB taşıyıcısıdır.
pub async fn usbip_import(usbip: &str, busid: &str) -> Result<(TcpStream, DevRecord)> {
    let mut s = TcpStream::connect(usbip).await.with_context(|| format!("usbip sunucusuna bağlanılamadı: {usbip}"))?;
    let mut hdr = Vec::with_capacity(40);
    hdr.extend_from_slice(&op_common(OP_REQ_IMPORT, 0));
    let mut b = [0u8; 32];
    let bb = busid.as_bytes();
    let n = bb.len().min(31);
    b[..n].copy_from_slice(&bb[..n]);
    hdr.extend_from_slice(&b);
    s.write_all(&hdr).await?;
    s.flush().await?;
    let (code, status) = read_op_common(&mut s).await?;
    if code != OP_REP_IMPORT || status != 0 {
        bail!("usbip IMPORT reddedildi: kod={code:#06x} durum={status}");
    }
    let rec = read_import_reply(&mut s).await?;
    Ok((s, rec))
}

/// Paylaşım dinleyicisi — her bağlantı için el sıkışma + tünel.
pub async fn serve_share(listener: TcpListener, cfg: ShareCfg) -> Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let cfg = cfg.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(stream, cfg).await {
                eprintln!("[paylaşım] {peer}: {e:#}");
            }
        });
    }
}

async fn handle_conn(stream: TcpStream, cfg: ShareCfg) -> Result<()> {
    let flags = cfg.flags();
    let mut s: BoxStream = if cfg.info.crypt {
        tls_wrap_server(stream).await?
    } else {
        Box::new(stream)
    };
    let desc = serde_json::to_string(&cfg.info)?;
    server_handshake(&mut s, &desc, &flags, cfg.password.as_deref()).await?;

    // cihaz kaydı yerel USB/IP sunucusundan alınır
    let devs = usbip_list(&cfg.usbip).await?;
    let rec = devs
        .iter()
        .find(|d| d.busid == cfg.info.busid)
        .cloned()
        .ok_or_else(|| anyhow!("busid bulunamadı: {} (mevcut: {:?})", cfg.info.busid, devs.iter().map(|d| &d.busid).collect::<Vec<_>>()))?;

    // istemciye cihaz kaydını bildir (KIND_DEV)
    let payload = serde_json::to_vec(&rec)?;
    let (fl, data) = compress_payload(&flags, &payload);
    let frame = Frame { kind: KIND_DEV, flags: fl, seq: 0, payload: data };
    s.write_all(&encode_frame(&frame)).await?;
    s.flush().await?;

    // cihazı USB/IP'ten içe aktar ve tüneli kur
    let (usb, _rec2) = usbip_import(&cfg.usbip, &cfg.info.busid).await?;
    relay_streams(s, flags, usb).await
}

/// UDP 5474 keşif sorgularına 5475'ten yanıt verir.
pub async fn run_discovery(shares: Arc<RwLock<Vec<ShareInfo>>>) -> Result<()> {
    let sock = UdpSocket::bind(("0.0.0.0", PORT_DISCOVERY)).await.with_context(|| format!("UDP {PORT_DISCOVERY} bağlanamadı"))?;
    let reply = UdpSocket::bind(("0.0.0.0", PORT_DISCOVERY_REPLY)).await.with_context(|| format!("UDP {PORT_DISCOVERY_REPLY} bağlanamadı"))?;
    let mut buf = [0u8; 2048];
    loop {
        let (n, src) = sock.recv_from(&mut buf).await?;
        if buf[..n].starts_with(b"USBNET?") {
            let list = shares.read().await.clone();
            let msg = serde_json::json!({ "proto": "usbnet-gate/1", "shares": list }).to_string();
            for _ in 0..2 {
                reply.send_to(msg.as_bytes(), src).await.ok();
            }
        }
    }
}

/// TCP 5473 — paylaşılan cihaz listesi (tek satır JSON).
pub async fn run_enumerate(listener: TcpListener, shares: Arc<RwLock<Vec<ShareInfo>>>) -> Result<()> {
    loop {
        let (mut s, _) = listener.accept().await?;
        let list = shares.read().await.clone();
        let msg = serde_json::json!({ "proto": "usbnet-gate/1", "shares": list }).to_string();
        let _ = s.write_all(msg.as_bytes()).await;
        let _ = s.write_all(b"\n").await;
        let _ = s.flush().await;
    }
}
