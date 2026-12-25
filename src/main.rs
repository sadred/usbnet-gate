//! usbnet — açık kaynak USB-over-network ağ geçidi (komut satırı).

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use usbnet_gate::client::{self, ConnectCfg};
use usbnet_gate::server::*;

#[derive(Parser)]
#[command(name = "usbnet", version, about = "usbnet-gate — açık kaynak USB-over-network ağ geçidi")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Yerel USB/IP sunucusundaki cihazları listele (usbipd-win / usbipd)
    Devices {
        #[arg(long, default_value = DEFAULT_USBIP)]
        usbip: String,
    },
    /// Bir cihazı ağa aç (USB Network Gate "share-usb-port" eşdeğeri)
    Share {
        /// USB/IP busid (ör. "1-1.2")
        #[arg(long)]
        busid: String,
        /// Dinlenecek TCP portu (1000..65535)
        #[arg(long, default_value_t = 3777)]
        port: u16,
        #[arg(long, default_value = "")]
        desc: String,
        /// Parola (verilirse bağlantı HMAC ile doğrulanır)
        #[arg(long)]
        password: Option<String>,
        /// TLS 1.3 ile şifrele
        #[arg(long)]
        crypt: bool,
        /// Trafiği sıkıştır
        #[arg(long)]
        compress: bool,
        /// 1 = zlib (en iyi boyut), 2 = lz4 (en iyi hız)
        #[arg(long, default_value_t = 1)]
        compress_type: u8,
        #[arg(long, default_value = DEFAULT_USBIP)]
        usbip: String,
        /// Paylaşım listesi dinleyicisi (TCP)
        #[arg(long, default_value = "0.0.0.0:5473")]
        enum_listen: String,
    },
    /// Uzak paylaşıma bağlan ve yerel bir USB/IP ucu olarak sun
    Connect {
        #[arg(long)]
        remote: String,
        #[arg(long)]
        password: Option<String>,
        #[arg(long)]
        crypt: bool,
        #[arg(long, default_value = "127.0.0.1:3241")]
        listen: String,
        #[arg(long, default_value = "1-1")]
        local_busid: String,
        #[arg(long)]
        auto_reconnect: bool,
    },
    /// Sunucudaki paylaşımları listele (TCP 5473)
    Enumerate {
        #[arg(long, default_value = "127.0.0.1:5473")]
        server: String,
    },
    /// UDP 5474 yayını ile sunucu ara
    Discover {
        #[arg(long, default_value = "0.0.0.0:5475")]
        listen: String,
        #[arg(long, default_value_t = 3)]
        seconds: u64,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Devices { usbip } => {
            let devs = usbip_list(&usbip).await?;
            if devs.is_empty() {
                println!("(cihaz yok)");
            }
            for d in devs {
                println!("{}", d.short());
            }
        }
        Cmd::Share { busid, port, desc, password, crypt, compress, compress_type, usbip, enum_listen } => {
            if !(1000..=65535).contains(&port) {
                anyhow::bail!("port 1000..65535 olmalı");
            }
            let compress = if compress { compress_type.clamp(1, 2) } else { 0 };
            let info = ShareInfo {
                name: busid.clone(),
                busid: busid.clone(),
                port,
                desc: desc.clone(),
                auth: password.is_some(),
                crypt,
                compress,
            };
            let cfg = ShareCfg { info: info.clone(), password: password.clone(), usbip };
            // paylaşım listesi + keşif (portlar meşgulse uyarı ver, veri yolunu düşürme)
            let shares = Arc::new(RwLock::new(vec![info.clone()]));
            let shares2 = shares.clone();
            tokio::spawn(async move {
                if let Err(e) = run_discovery(shares2).await {
                    eprintln!("uyarı: keşif kapalı: {e:#}");
                }
            });
            match TcpListener::bind(&enum_listen).await {
                Ok(l) => {
                    let shares3 = shares.clone();
                    tokio::spawn(async move {
                        let _ = run_enumerate(l, shares3).await;
                    });
                }
                Err(e) => eprintln!("uyarı: {enum_listen} bağlanamadı ({e}); listeleme kapalı"),
            }
            let listener = TcpListener::bind(("0.0.0.0", port)).await?;
            println!(
                "paylaşılıyor: busid={} port={} şifreleme={} sıkıştırma={} parola={} — {}",
                busid, port, crypt, compress, password.is_some(), listener.local_addr()?
            );
            serve_share(listener, cfg).await?;
        }
        Cmd::Connect { remote, password, crypt, listen, local_busid, auto_reconnect } => {
            let cfg = ConnectCfg { remote, password, crypt, listen, local_busid };
            if auto_reconnect {
                client::connect_loop(cfg, None).await?;
            } else {
                client::connect_once(&cfg).await?;
            }
        }
        Cmd::Enumerate { server } => {
            let v = client::enumerate(&server).await?;
            println!("{}", serde_json::to_string_pretty(&v)?);
        }
        Cmd::Discover { listen, seconds } => {
            let v = client::discover(&listen, seconds).await?;
            println!("{} yanıt", v.len());
            for x in v {
                println!("{}", serde_json::to_string_pretty(&x)?);
            }
        }
    }
    Ok(())
}
