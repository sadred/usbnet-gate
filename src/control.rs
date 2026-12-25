//! Denetim kanalı — GUI ↔ servis (USB Network Gate'in `\\.\pipe\UsbServiceControl` /
//! TCP 5475 yönetim kanalının karşılığı).
//!
//! Tek satır JSON istek → tek satır JSON yanıt:
//!   {"cmd":"hello"}
//!   {"cmd":"refresh"}
//!   {"cmd":"share","busid":"1-1.2","port":3777,"desc":"…","password":"…","crypt":true,"compress":2}
//!   {"cmd":"unshare","busid":"1-1.2"} | {"cmd":"unshare_all"}
//!   {"cmd":"add_remote","host":"1.2.3.4:3777","password":"…","crypt":true}
//!   {"cmd":"disconnect","key":"1.2.3.4:3777"} | {"cmd":"disconnect_all"}
//!   {"cmd":"logs"}

use crate::client::{self, ConnectCfg};
use crate::server::{self, ShareCfg, ShareInfo};
use crate::usbip::DevRecord;
use anyhow::Result;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Mutex, RwLock};
use tokio::task::JoinHandle;

pub struct ShareEntry {
    pub info: ShareInfo,
    pub password: Option<String>,
    pub handle: JoinHandle<()>,
}

pub struct RemoteEntry {
    pub host: String,
    pub listen: String,
    pub local_busid: String,
    pub crypt: bool,
    pub password: Option<String>,
    pub handle: JoinHandle<()>,
}

pub struct DaemonState {
    pub usbip: String,
    pub shares: RwLock<BTreeMap<String, ShareEntry>>,
    pub remotes: RwLock<BTreeMap<String, RemoteEntry>>,
    pub local: RwLock<Vec<DevRecord>>,
    pub share_list: Arc<RwLock<Vec<ShareInfo>>>,
    pub logs: Mutex<Vec<String>>,
    started: Instant,
    port_seq: AtomicU64,
}

impl DaemonState {
    pub fn new(usbip: &str) -> Self {
        Self {
            usbip: usbip.to_string(),
            shares: RwLock::new(BTreeMap::new()),
            remotes: RwLock::new(BTreeMap::new()),
            local: RwLock::new(Vec::new()),
            share_list: Arc::new(RwLock::new(Vec::new())),
            logs: Mutex::new(Vec::new()),
            started: Instant::now(),
            port_seq: AtomicU64::new(0),
        }
    }

    pub async fn log(&self, m: impl Into<String>) {
        let t = self.started.elapsed().as_secs();
        let line = format!("[{:02}:{:02}:{:02}] {}", t / 3600, (t / 60) % 60, t % 60, m.into());
        let mut g = self.logs.lock().await;
        g.push(line);
        if g.len() > 500 {
            let cut = g.len() - 500;
            g.drain(..cut);
        }
    }

    async fn sync_share_list(&self) {
        let g = self.shares.read().await;
        let v: Vec<ShareInfo> = g.values().map(|s| s.info.clone()).collect();
        drop(g);
        *self.share_list.write().await = v;
    }

    async fn refresh_local(&self) -> Result<usize> {
        let devs = server::usbip_list(&self.usbip).await?;
        let n = devs.len();
        *self.local.write().await = devs;
        Ok(n)
    }

    fn next_local_port(&self) -> u16 {
        // 3241'den başlayan yerel USB/IP uçları; çakışırsa bind hatası döner
        3241 + (self.port_seq.fetch_add(1, Ordering::SeqCst) as u16 % 100)
    }

    async fn snapshot(&self) -> Value {
        let local: Vec<Value> = self
            .local
            .read()
            .await
            .iter()
            .map(|d| {
                json!({
                    "busid": d.busid, "path": d.path, "vid": d.id_vendor, "pid": d.id_product,
                    "class": d.b_device_class, "subclass": d.b_device_subclass, "proto": d.b_device_protocol,
                    "bus": d.busnum, "dev": d.devnum, "speed": d.speed, "bcd": d.bcd_device,
                    "short": d.short()
                })
            })
            .collect();
        let shares: Vec<Value> = self
            .shares
            .read()
            .await
            .values()
            .map(|s| {
                json!({
                    "busid": s.info.busid, "port": s.info.port, "desc": s.info.desc,
                    "auth": s.info.auth, "crypt": s.info.crypt, "compress": s.info.compress,
                    "name": s.info.name
                })
            })
            .collect();
        let remotes: Vec<Value> = self
            .remotes
            .read()
            .await
            .iter()
            .map(|(k, r)| {
                json!({
                    "key": k, "host": r.host, "listen": r.listen, "local_busid": r.local_busid,
                    "crypt": r.crypt, "auth": r.password.is_some(), "alive": !r.handle.is_finished()
                })
            })
            .collect();
        json!({
            "ok": true, "version": env!("CARGO_PKG_VERSION"), "usbip": self.usbip,
            "local": local, "shares": shares, "remotes": remotes
        })
    }
}

pub async fn run_daemon(control: &str, usbip: &str) -> Result<()> {
    let st = Arc::new(DaemonState::new(usbip));

    // keşif + listeleme dinleyicileri (portlar meşgulse uyarı)
    {
        let sl = st.share_list.clone();
        tokio::spawn(async move {
            if let Err(e) = server::run_discovery(sl).await {
                eprintln!("uyarı: keşif kapalı: {e:#}");
            }
        });
    }
    match TcpListener::bind(("0.0.0.0", server::PORT_ENUM)).await {
        Ok(l) => {
            let sl = st.share_list.clone();
            tokio::spawn(async move {
                let _ = server::run_enumerate(l, sl).await;
            });
        }
        Err(e) => eprintln!("uyarı: TCP {} bağlanamadı ({e})", server::PORT_ENUM),
    }

    if let Err(e) = st.refresh_local().await {
        st.log(format!("yerel usbipd'ye bağlanılamadı ({}): {e:#}", st.usbip)).await;
    } else {
        let n = st.local.read().await.len();
        st.log(format!("servis hazır · {n} yerel cihaz görünüyor")).await;
    }

    let l = TcpListener::bind(control).await?;
    println!(
        "usbnet daemon {} · denetim {control} · usbip {} · liste TCP {} · keşif UDP {}/{}",
        env!("CARGO_PKG_VERSION"),
        st.usbip,
        server::PORT_ENUM,
        server::PORT_DISCOVERY,
        server::PORT_DISCOVERY_REPLY
    );
    loop {
        let (s, _) = l.accept().await?;
        let st2 = st.clone();
        tokio::spawn(async move {
            if let Err(e) = handle_conn(s, st2).await {
                eprintln!("kontrol: {e:#}");
            }
        });
    }
}

async fn handle_conn(s: TcpStream, st: Arc<DaemonState>) -> Result<()> {
    let (r, mut w) = s.into_split();
    let mut lines = BufReader::new(r).lines();
    while let Some(line) = lines.next_line().await? {
        let line = line.trim().to_string();
        if line.is_empty() {
            continue;
        }
        let v: Value = match serde_json::from_str(&line) {
            Ok(v) => v,
            Err(e) => {
                let _ = w.write_all(format!("{}\n", json!({"ok": false, "error": format!("JSON: {e}")})).as_bytes()).await;
                continue;
            }
        };
        let resp = dispatch(&st, v).await;
        w.write_all(format!("{}\n", resp).as_bytes()).await?;
        w.flush().await?;
    }
    Ok(())
}

async fn dispatch(st: &Arc<DaemonState>, v: Value) -> Value {
    let cmd = v.get("cmd").and_then(|c| c.as_str()).unwrap_or("");
    match cmd {
        "hello" => {
            let _ = st.refresh_local().await;
            st.snapshot().await
        }
        "refresh" => match st.refresh_local().await {
            Ok(_) => st.snapshot().await,
            Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
        },
        "share" => cmd_share(st, v).await,
        "unshare" => {
            let busid = v.get("busid").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let mut g = st.shares.write().await;
            match g.remove(&busid) {
                Some(e) => {
                    e.handle.abort();
                    drop(g);
                    st.sync_share_list().await;
                    st.log(format!("paylaşım kapatıldı: {busid}")).await;
                    st.snapshot().await
                }
                None => json!({"ok": false, "error": format!("paylaşım yok: {busid}")}),
            }
        }
        "unshare_all" => {
            let mut g = st.shares.write().await;
            let n = g.len();
            for (_, e) in g.iter() {
                e.handle.abort();
            }
            g.clear();
            drop(g);
            st.sync_share_list().await;
            st.log(format!("tüm paylaşımlar kapatıldı ({n})")).await;
            st.snapshot().await
        }
        "add_remote" => cmd_add_remote(st, v).await,
        "disconnect" => {
            let key = v.get("key").and_then(|x| x.as_str()).unwrap_or("").to_string();
            let mut g = st.remotes.write().await;
            match g.remove(&key) {
                Some(e) => {
                    e.handle.abort();
                    drop(g);
                    st.log(format!("bağlantı kesildi: {key}")).await;
                    st.snapshot().await
                }
                None => json!({"ok": false, "error": format!("uzak cihaz yok: {key}")}),
            }
        }
        "disconnect_all" => {
            let mut g = st.remotes.write().await;
            let n = g.len();
            for (_, e) in g.iter() {
                e.handle.abort();
            }
            g.clear();
            drop(g);
            st.log(format!("tüm uzak bağlantılar kesildi ({n})")).await;
            st.snapshot().await
        }
        "logs" => {
            let g = st.logs.lock().await;
            json!({"ok": true, "logs": *g})
        }
        "discover" => {
            let secs = v.get("seconds").and_then(|x| x.as_u64()).unwrap_or(2);
            match client::discover("0.0.0.0:0", secs).await {
                Ok(list) => json!({"ok": true, "found": list}),
                Err(e) => json!({"ok": false, "error": format!("{e:#}")}),
            }
        }
        "ping" => json!({"ok": true, "pong": true}),
        other => json!({"ok": false, "error": format!("bilinmeyen komut: {other}")}),
    }
}

async fn cmd_share(st: &Arc<DaemonState>, v: Value) -> Value {
    let busid = v.get("busid").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let port = v.get("port").and_then(|x| x.as_u64()).unwrap_or(3777) as u16;
    let desc = v.get("desc").and_then(|x| x.as_str()).unwrap_or("").to_string();
    let password = v.get("password").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string());
    let crypt = v.get("crypt").and_then(|x| x.as_bool()).unwrap_or(false);
    let compress = v.get("compress").and_then(|x| x.as_u64()).unwrap_or(0) as u8;
    if !(1000..=65535).contains(&port) {
        return json!({"ok": false, "error": "port 1000..65535 olmalı"});
    }
    if !st.local.read().await.iter().any(|d| d.busid == busid) {
        if let Err(e) = st.refresh_local().await {
            return json!({"ok": false, "error": format!("yerel usbipd'ye bağlanılamadı: {e:#}")});
        }
        if !st.local.read().await.iter().any(|d| d.busid == busid) {
            return json!({"ok": false, "error": format!("busid USB/IP listesinde yok: {busid} (önce usbipd bind)")});
        }
    }
    if st.shares.read().await.contains_key(&busid) {
        return json!({"ok": false, "error": format!("zaten paylaşılıyor: {busid}")});
    }
    let listener = match TcpListener::bind(("0.0.0.0", port)).await {
        Ok(l) => l,
        Err(e) => return json!({"ok": false, "error": format!("TCP {port} bağlanamadı: {e}")}),
    };
    let info = ShareInfo {
        name: busid.clone(),
        busid: busid.clone(),
        port,
        desc,
        auth: password.is_some(),
        crypt,
        compress: compress.min(2),
    };
    let cfg = ShareCfg { info: info.clone(), password: password.clone(), usbip: st.usbip.clone() };
    let handle = tokio::spawn(async move {
        let _ = server::serve_share(listener, cfg).await;
    });
    st.shares.write().await.insert(busid.clone(), ShareEntry { info, password: password.clone(), handle });
    st.sync_share_list().await;
    st.log(format!("paylaşılıyor: {busid} · TCP {port} · şifreleme={crypt} · sıkıştırma={compress} · parola={}", password.is_some())).await;
    st.snapshot().await
}

async fn cmd_add_remote(st: &Arc<DaemonState>, v: Value) -> Value {
    let host = v.get("host").and_then(|x| x.as_str()).unwrap_or("").to_string();
    if host.is_empty() || !host.contains(':') {
        return json!({"ok": false, "error": "host biçimi: ip:port"});
    }
    let password = v.get("password").and_then(|x| x.as_str()).filter(|s| !s.is_empty()).map(|s| s.to_string());
    let crypt = v.get("crypt").and_then(|x| x.as_bool()).unwrap_or(false);
    let local_busid = v.get("local_busid").and_then(|x| x.as_str()).unwrap_or("1-1").to_string();
    if st.remotes.read().await.contains_key(&host) {
        return json!({"ok": false, "error": format!("zaten ekli: {host}")});
    }
    let listen = format!("127.0.0.1:{}", st.next_local_port());
    let cfg = ConnectCfg { remote: host.clone(), password: password.clone(), crypt, listen: listen.clone(), local_busid: local_busid.clone() };
    let h = st.clone();
    let handle = tokio::spawn(async move {
        let _ = client::connect_loop(cfg, None).await;
    });
    st.remotes.write().await.insert(
        host.clone(),
        RemoteEntry { host: host.clone(), listen: listen.clone(), local_busid: local_busid.clone(), crypt, password, handle },
    );
    st.log(format!("uzak cihaz eklendi: {host} → yerel USB/IP {listen} · busid {local_busid} · şifreleme={crypt}")).await;
    let _ = h;
    st.snapshot().await
}
