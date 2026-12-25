//! `usbnet demo` — sürücü ve usbipd gerektirmeyen kendi kendine sınama.
//!
//! Sahte usbipd + sunucu + tünel + istemci + sahte VHCI'yi tek süreçte kurar;
//! GET_DESCRIPTOR URB'sinin uçtan uca döndüğünü doğrular.

use crate::client::{connect_once, ConnectCfg};
use crate::server::{serve_share, ShareCfg, ShareInfo};
use crate::usbip::*;
use anyhow::{bail, Result};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub const DEMO_VID: u16 = 0x0403;
pub const DEMO_PID: u16 = 0xfa21;
pub const DEMO_BUSID: &str = "1-1.2";

fn demo_record() -> DevRecord {
    DevRecord {
        path: DEMO_BUSID.into(),
        busid: DEMO_BUSID.into(),
        busnum: 1,
        devnum: 2,
        speed: 2,
        id_vendor: DEMO_VID,
        id_product: DEMO_PID,
        bcd_device: 0x0100,
        b_device_class: 0,
        b_device_subclass: 0,
        b_device_protocol: 0,
        b_configuration_value: 1,
        b_num_configurations: 1,
        b_num_interfaces: 1,
    }
}

async fn mock_usbipd() -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = match l.accept().await {
                Ok(x) => x,
                Err(_) => break,
            };
            tokio::spawn(async move {
                let rec = demo_record();
                let (code, _) = match read_op_common(&mut s).await {
                    Ok(x) => x,
                    Err(_) => return,
                };
                match code {
                    OP_REQ_DEVLIST => {
                        let _ = write_devlist_reply(&mut s, std::slice::from_ref(&rec)).await;
                    }
                    OP_REQ_IMPORT => {
                        let mut bus = [0u8; 32];
                        if s.read_exact(&mut bus).await.is_err() {
                            return;
                        }
                        if write_import_reply(&mut s, &rec).await.is_err() {
                            return;
                        }
                        let mut hdr = [0u8; URB_HEADER_LEN];
                        if s.read_exact(&mut hdr).await.is_err() {
                            return;
                        }
                        let h = decode_submit(&hdr).unwrap();
                        if h.direction == 0 && h.transfer_buffer_length > 0 {
                            let mut d = vec![0u8; h.transfer_buffer_length as usize];
                            let _ = s.read_exact(&mut d).await;
                        }
                        let data = device_descriptor(DEMO_VID, DEMO_PID);
                        let n = data.len().min(h.transfer_buffer_length.max(0) as usize);
                        let ret = RetSubmit {
                            seqnum: h.seqnum,
                            devid: h.devid,
                            direction: h.direction,
                            ep: h.ep,
                            status: 0,
                            actual_length: n as i32,
                            data: data[..n].to_vec(),
                        };
                        let _ = s.write_all(&ret.encode()).await;
                        let _ = s.flush().await;
                        let mut b = [0u8; 1024];
                        let _ = s.read(&mut b).await;
                    }
                    _ => {}
                }
            });
        }
    });
    addr
}

async fn free_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap().port()
}

/// Tek bir senaryoyu koşar; başarıda GET_DESCRIPTOR yanıtının hex'ini döndürür.
pub async fn scenario(crypt: bool, compress: u8, password: Option<&str>) -> Result<String> {
    let usbip = mock_usbipd().await;
    let share_port = free_port().await;
    let sl = TcpListener::bind(("127.0.0.1", share_port)).await?;
    let cfg = ShareCfg {
        info: ShareInfo {
            name: DEMO_BUSID.into(),
            busid: DEMO_BUSID.into(),
            port: share_port,
            desc: "demo cihazı".into(),
            auth: password.is_some(),
            crypt,
            compress,
        },
        password: password.map(|s| s.to_string()),
        usbip,
    };
    tokio::spawn(async move {
        let _ = serve_share(sl, cfg).await;
    });

    let client_port = free_port().await;
    let ccfg = ConnectCfg {
        remote: format!("127.0.0.1:{share_port}"),
        password: password.map(|s| s.to_string()),
        crypt,
        listen: format!("127.0.0.1:{client_port}"),
        local_busid: "1-1".into(),
    };
    let client_task = tokio::spawn(async move { connect_once(&ccfg).await });

    let mut vhci = None;
    for _ in 0..200 {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", client_port)).await {
            vhci = Some(s);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    let mut vhci = match vhci {
        Some(v) => v,
        None => bail!("demo: istemci yerel ucu açılmadı"),
    };

    // 1) DEVLIST
    vhci.write_all(&op_common(OP_REQ_DEVLIST, 0)).await?;
    vhci.flush().await?;
    let (code, _) = read_op_common(&mut vhci).await?;
    if code != OP_REP_DEVLIST {
        bail!("demo: DEVLIST yanıtı beklenmedik ({code:#06x})");
    }
    let devs = read_devlist_reply(&mut vhci).await?;
    if devs.len() != 1 || devs[0].id_vendor != DEMO_VID || devs[0].id_product != DEMO_PID {
        bail!("demo: cihaz kaydı uyuşmuyor");
    }

    // 2) IMPORT
    let mut imp = Vec::new();
    imp.extend_from_slice(&op_common(OP_REQ_IMPORT, 0));
    let mut bus = [0u8; 32];
    bus[..3].copy_from_slice(b"1-1");
    imp.extend_from_slice(&bus);
    vhci.write_all(&imp).await?;
    vhci.flush().await?;
    let (code, _) = read_op_common(&mut vhci).await?;
    if code != OP_REP_IMPORT {
        bail!("demo: IMPORT reddedildi ({code:#06x})");
    }
    let imported = read_import_reply(&mut vhci).await?;

    // 3) GET_DESCRIPTOR 18 bayt IN
    let h = SubmitHeader {
        command: CMD_SUBMIT,
        seqnum: 7,
        devid: imported.devid(),
        direction: 1,
        ep: 0,
        transfer_flags: 0,
        transfer_buffer_length: 18,
        start_frame: 0,
        number_of_packets: 0,
        interval: 0,
        setup: [0x80, 0x06, 0x00, 0x01, 0x00, 0x00, 0x12, 0x00],
    };
    vhci.write_all(&encode_submit(&h)).await?;
    vhci.flush().await?;

    let mut hdr = [0u8; URB_HEADER_LEN];
    tokio::time::timeout(std::time::Duration::from_secs(5), vhci.read_exact(&mut hdr)).await??;
    let alen = u32::from_be_bytes(hdr[24..28].try_into().unwrap()) as usize;
    let mut full = hdr.to_vec();
    let mut data = vec![0u8; alen];
    vhci.read_exact(&mut data).await?;
    full.extend_from_slice(&data);
    let ret = decode_ret_submit(&full)?;
    if ret.seqnum != 7 || ret.status != 0 || ret.data != device_descriptor(DEMO_VID, DEMO_PID) {
        bail!("demo: RET_SUBMIT uyuşmuyor (seq={} durum={} len={})", ret.seqnum, ret.status, ret.data.len());
    }

    drop(vhci);
    let _ = client_task.await;
    Ok(format!(
        "DEVLIST 1 cihaz {:04x}:{:04x} · IMPORT OK · GET_DESCRIPTOR {} bayt = {}",
        DEMO_VID,
        DEMO_PID,
        ret.data.len(),
        hex::encode(&ret.data)
    ))
}

/// Üç senaryoyu koşar (düz, zlib+parola, TLS+lz4+parola).
pub async fn run_all() -> Result<Vec<String>> {
    let mut out = Vec::new();
    out.push(format!("düz:              {}", scenario(false, 0, None).await?));
    out.push(format!("zlib + parola:    {}", scenario(false, 1, Some("gizli")).await?));
    out.push(format!("TLS + lz4 + parola: {}", scenario(true, 2, Some("gizli")).await?));
    Ok(out)
}

/// `usbnet doctor` yardımcıları.
pub fn find_on_path(name: &str) -> Option<String> {
    let out = std::process::Command::new("where").arg(name).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8_lossy(&out.stdout);
    s.lines().next().map(|l| l.trim().to_string())
}
