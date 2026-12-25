//! İstemci tarafı: uzak paylaşıma bağlan, yerel bir USB/IP uç noktası olarak sun.

use crate::proto::*;
use crate::tunnel::*;
use crate::server::{DISCOVERY_QUERY, PORT_DISCOVERY};
use crate::usbip::*;
use anyhow::{anyhow, bail, Context, Result};
use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone, Debug)]
pub struct ConnectCfg {
    /// sunucu adresi: "host:port"
    pub remote: String,
    pub password: Option<String>,
    pub crypt: bool,
    /// yerel USB/IP uç noktası (VHCI buraya `usbip attach` eder)
    pub listen: String,
    /// yerel dosyada görünecek busid (ör. "1-1")
    pub local_busid: String,
}

/// Tek bir oturum: bağlan → el sıkışma → cihaz kaydı → yerel USB/IP sunucusu → relay.
pub async fn connect_once(cfg: &ConnectCfg) -> Result<()> {
    let tcp = TcpStream::connect(&cfg.remote).await.with_context(|| format!("sunucuya bağlanılamadı: {}", cfg.remote))?;
    let host = cfg.remote.rsplit_once(':').map(|x| x.0.to_string()).unwrap_or_else(|| cfg.remote.clone());
    let mut s: BoxStream = if cfg.crypt {
        tls_wrap_client(&host, tcp).await?
    } else {
        Box::new(tcp)
    };
    let (_desc, flags) = client_handshake(&mut s, cfg.password.as_deref()).await?;

    let f = read_frame_from(&mut s).await?;
    if f.kind != KIND_DEV {
        bail!("DEV çerçevesi beklendi, gelen tür {}", f.kind);
    }
    let mut rec: DevRecord = serde_json::from_slice(&f.payload).context("cihaz kaydı çözülemedi")?;
    rec.path = cfg.local_busid.clone();
    rec.busid = cfg.local_busid.clone();

    let listener = TcpListener::bind(&cfg.listen).await.with_context(|| format!("yerel uç bağlanamadı: {}", cfg.listen))?;
    let local = listener.local_addr()?;
    println!("hazır: yerel USB/IP ucu {local} · busid {} · {:04x}:{:04x}", rec.busid, rec.id_vendor, rec.id_product);

    // VHCI bağlantısını bekle
    let (mut lc, peer) = listener.accept().await?;
    println!("VHCI bağlandı: {peer}");
    loop {
        let (code, _status) = read_op_common(&mut lc).await.context("usbip başlığı")?;
        match code {
            OP_REQ_DEVLIST => {
                write_devlist_reply(&mut lc, std::slice::from_ref(&rec)).await?;
            }
            OP_REQ_IMPORT => {
                let mut bus = [0u8; 32];
                lc.read_exact(&mut bus).await?;
                write_import_reply(&mut lc, &rec).await?;
                break;
            }
            other => bail!("beklenmeyen usbip kodu: {other:#06x}"),
        }
    }
    relay_streams(s, flags, lc).await
}

/// Otomatik yeniden bağlanma döngüsü (UNGET `--auto-reconnect` eşdeğeri).
pub async fn connect_loop(cfg: ConnectCfg, retries: Option<u32>) -> Result<()> {
    let mut attempt = 0u32;
    loop {
        match connect_once(&cfg).await {
            Ok(()) => {
                attempt = 0;
                println!("oturum kapandı");
            }
            Err(e) => {
                attempt += 1;
                eprintln!("bağlantı hatası ({attempt}): {e:#}");
            }
        }
        if let Some(max) = retries {
            if attempt >= max {
                bail!("yeniden bağlanma denemeleri tükendi");
            }
        }
        let wait = std::cmp::min(30, 1u64 << attempt.min(4));
        let _ = anyhow::Result::<()>::Ok(());
        tokio::time::sleep(std::time::Duration::from_secs(wait)).await;
    }
}

/// Uzak sunucudaki paylaşımları listeler (TCP 5473, tek satır JSON).
pub async fn enumerate(server: &str) -> Result<serde_json::Value> {
    let mut s = TcpStream::connect(server).await.with_context(|| format!("listeleme sunucusuna bağlanılamadı: {server}"))?;
    let mut buf = Vec::new();
    tokio::io::AsyncReadExt::read_to_end(&mut s, &mut buf).await?;
    let txt = String::from_utf8_lossy(&buf);
    let line = txt.lines().next().unwrap_or("").trim();
    if line.is_empty() {
        return Err(anyhow!("boş yanıt"));
    }
    Ok(serde_json::from_str(line)?)
}

/// UDP 5474'e yayın yapar, 5475'teki yanıtları toplar.
pub async fn discover(bind: &str, seconds: u64) -> Result<Vec<serde_json::Value>> {
    use tokio::net::UdpSocket;
    let sock = UdpSocket::bind(bind).await.context("keşif soketi")?;
    sock.set_broadcast(true).ok();
    sock.send_to(DISCOVERY_QUERY, format!("255.255.255.255:{PORT_DISCOVERY}")).await.ok();
    sock.send_to(DISCOVERY_QUERY, format!("127.0.0.1:{PORT_DISCOVERY}")).await.ok();
    let mut out = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(seconds);
    loop {
        let now = tokio::time::Instant::now();
        if now >= deadline {
            break;
        }
        match tokio::time::timeout(deadline - now, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, src))) => {
                if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&buf[..n]) {
                    out.push(serde_json::json!({ "from": src.to_string(), "data": v }));
                }
            }
            _ => break,
        }
    }
    Ok(out)
}
