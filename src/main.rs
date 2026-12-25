//! usbnet — açık kaynak USB-over-network ağ geçidi (komut satırı).

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio::sync::RwLock;
use usbnet_gate::client::{self, ConnectCfg};
use usbnet_gate::demo;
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
        /// Paylaşmadan önce cihazı `usbipd bind` ile USB/IP'e bağla (yönetici ister)
        #[arg(long)]
        bind: bool,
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
    /// Önkoşulları denetle (usbipd-win, usbip.exe, portlar) + kendini sına
    Doctor {
        #[arg(long, default_value = DEFAULT_USBIP)]
        usbip: String,
        /// Kendi kendine sınamayı atla
        #[arg(long)]
        no_demo: bool,
    },
    /// Sürücüsüz kendi kendine sınama: dahili sahte usbipd + sunucu + istemci + sahte VHCI
    Demo {
        /// Yalnız bir senaryo: 0 düz, 1 zlib+parola, 2 TLS+lz4+parola
        #[arg(long)]
        mode: Option<u8>,
    },
    /// Servis: paylaşımları ve uzak bağlantıları yöneten arka plan süreci (GUI bunu kullanır)
    Daemon {
        #[arg(long, default_value = "127.0.0.1:5475")]
        control: String,
        #[arg(long, default_value = DEFAULT_USBIP)]
        usbip: String,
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
        Cmd::Share { busid, port, desc, password, crypt, compress, compress_type, usbip, enum_listen, bind } => {
            if !(1000..=65535).contains(&port) {
                anyhow::bail!("port 1000..65535 olmalı");
            }
            if bind {
                let st = std::process::Command::new("usbipd").args(["bind", "--busid", &busid]).status();
                match st {
                    Ok(s) if s.success() => println!("usbipd bind {busid}: OK"),
                    Ok(s) => eprintln!("uyarı: usbipd bind çıkış kodu {s}"),
                    Err(e) => eprintln!("uyarı: usbipd çalıştırılamadı: {e}"),
                }
            }
            let devs = match usbip_list(&usbip).await {
                Ok(d) => d,
                Err(e) => anyhow::bail!(
                    "yerel usbipd'ye bağlanılamadı ({usbip}): {e:#}\n  usbipd-win kurulu ve servisi çalışıyor mu?\n    winget install --exact dorssel.usbipd-win\n    sc start usbipd"
                ),
            };
            if !devs.iter().any(|d| d.busid == busid) {
                let list: Vec<String> = devs.iter().map(|d| d.short()).collect();
                anyhow::bail!(
                    "busid {busid} USB/IP listesinde yok. Önce `usbipd bind --busid {busid}` (ya da --bind) çalıştırın.\n  mevcut: {}",
                    if list.is_empty() { "(boş)".to_string() } else { list.join(" | ") }
                );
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
        Cmd::Doctor { usbip, no_demo } => {
            println!("usbnet-gate {} — önkoşul denetimi", env!("CARGO_PKG_VERSION"));
            println!("· yerel USB/IP sunucusu ({usbip}):");
            match usbip_list(&usbip).await {
                Ok(devs) => {
                    println!("  [OK] yanıt verdi, {} cihaz", devs.len());
                    for d in &devs {
                        println!("       {}", d.short());
                    }
                }
                Err(e) => {
                    println!("  [HATA] {e:#}");
                    println!("  → usbipd-win kurulu ve servisi çalışıyor mu?");
                    println!("       winget install --exact dorssel.usbipd-win");
                    println!("       sc start usbipd");
                    println!("  → cihazı paylaşıma açma: usbipd bind --busid <busid>  (yönetici)");
                }
            }
            println!("· araçlar:");
            match demo::find_on_path("usbipd.exe") {
                Some(p) => println!("  [OK] usbipd.exe: {p}"),
                None => println!("  [--] usbipd.exe PATH'te yok (sunucu tarafı: usbipd-win)"),
            }
            match demo::find_on_path("usbip.exe") {
                Some(p) => println!("  [OK] usbip.exe: {p}"),
                None => println!("  [--] usbip.exe PATH'te yok (istemci VHCI: usbip-win2 ya da usbipd-win istemcisi)"),
            }
            println!("· portlar: TCP 5473 liste · UDP 5474/5475 keşif · paylaşım 3777 · istemci yerele 3241");
            if !no_demo {
                println!("· kendi kendine sınama (sürücü gerekmez):");
                for line in demo::run_all().await? {
                    println!("  [OK] {line}");
                }
            }
        }
        Cmd::Demo { mode } => match mode {
            None => {
                for line in demo::run_all().await? {
                    println!("[OK] {line}");
                }
            }
            Some(0) => println!("[OK] {}", demo::scenario(false, 0, None).await?),
            Some(1) => println!("[OK] {}", demo::scenario(false, 1, Some("gizli")).await?),
            Some(2) => println!("[OK] {}", demo::scenario(true, 2, Some("gizli")).await?),
            Some(m) => anyhow::bail!("bilinmeyen mod {m} (0, 1, 2)"),
        },
        Cmd::Daemon { control, usbip } => {
            usbnet_gate::control::run_daemon(&control, &usbip).await?;
        }
    }
    Ok(())
}
