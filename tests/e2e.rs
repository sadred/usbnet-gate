//! Uçtan uca sınama: sahte usbipd → `usbnet-gate` sunucusu → tünel → istemci →
//! sahte VHCI (usbip istemcisi). Kernel sürücüsü gerekmez.
//!
//! Her senaryoda: DEVLIST → IMPORT → CMD_SUBMIT(GET_DESCRIPTOR) → RET_SUBMIT(18 bayt).

use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use usbnet_gate::client::{connect_once, ConnectCfg};
use usbnet_gate::server::{serve_share, ShareCfg, ShareInfo};
use usbnet_gate::usbip::*;

const VID: u16 = 0x0403;
const PID: u16 = 0xfa21;
const BUSID: &str = "1-1.2";

fn test_record() -> DevRecord {
    DevRecord {
        path: BUSID.into(),
        busid: BUSID.into(),
        busnum: 1,
        devnum: 2,
        speed: 2,
        id_vendor: VID,
        id_product: PID,
        bcd_device: 0x0100,
        b_device_class: 0,
        b_device_subclass: 0,
        b_device_protocol: 0,
        b_configuration_value: 1,
        b_num_configurations: 1,
        b_num_interfaces: 1,
    }
}

/// Sahte usbipd: DEVLIST/IMPORT yanıtlar, IMPORT sonrası ilk CMD_SUBMIT'a
/// cihaz tanımlayıcısıyla RET_SUBMIT verir.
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
                let rec = test_record();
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
                        // ilk URB: GET_DESCRIPTOR
                        let mut hdr = [0u8; URB_HEADER_LEN];
                        if s.read_exact(&mut hdr).await.is_err() {
                            return;
                        }
                        let h = decode_submit(&hdr).unwrap();
                        // OUT verisi varsa oku
                        if h.direction == 0 && h.transfer_buffer_length > 0 {
                            let mut d = vec![0u8; h.transfer_buffer_length as usize];
                            let _ = s.read_exact(&mut d).await;
                        }
                        let data = device_descriptor(VID, PID);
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
                        // bağlantı kapanana kadar bekle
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

fn free_port() -> u16 {
    let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().port()
}

async fn scenario(crypt: bool, compress: u8, password: Option<&str>) {
    let usbip = mock_usbipd().await;
    let share_port = free_port();
    let sl = TcpListener::bind(("127.0.0.1", share_port)).await.unwrap();
    let cfg = ShareCfg {
        info: ShareInfo {
            name: BUSID.into(),
            busid: BUSID.into(),
            port: share_port,
            desc: "sınama cihazı".into(),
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

    let client_port = free_port();
    let ccfg = ConnectCfg {
        remote: format!("127.0.0.1:{share_port}"),
        password: password.map(|s| s.to_string()),
        crypt,
        listen: format!("127.0.0.1:{client_port}"),
        local_busid: "1-1".into(),
    };
    let client_task = tokio::spawn(async move { connect_once(&ccfg).await });

    // sahte VHCI: yerel uca bağlan
    let mut vhci = None;
    for _ in 0..100 {
        if let Ok(s) = TcpStream::connect(("127.0.0.1", client_port)).await {
            vhci = Some(s);
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let mut vhci = vhci.expect("istemci yerel ucu açılmadı");

    // 1) DEVLIST
    vhci.write_all(&op_common(OP_REQ_DEVLIST, 0)).await.unwrap();
    vhci.flush().await.unwrap();
    let (code, _) = read_op_common(&mut vhci).await.unwrap();
    assert_eq!(code, OP_REP_DEVLIST);
    let devs = read_devlist_reply(&mut vhci).await.unwrap();
    assert_eq!(devs.len(), 1);
    assert_eq!((devs[0].id_vendor, devs[0].id_product), (VID, PID));
    assert_eq!(devs[0].busid, "1-1");

    // 2) IMPORT
    let mut imp = Vec::new();
    imp.extend_from_slice(&op_common(OP_REQ_IMPORT, 0));
    let mut bus = [0u8; 32];
    bus[..4].copy_from_slice(b"1-1\0");
    imp.extend_from_slice(&bus);
    vhci.write_all(&imp).await.unwrap();
    vhci.flush().await.unwrap();
    let (code, _) = read_op_common(&mut vhci).await.unwrap();
    assert_eq!(code, OP_REP_IMPORT);
    let imported = read_import_reply(&mut vhci).await.unwrap();
    assert_eq!(imported.id_vendor, VID);

    // 3) GET_DESCRIPTOR (18 bayt, IN)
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
    vhci.write_all(&encode_submit(&h)).await.unwrap();
    vhci.flush().await.unwrap();

    let mut hdr = [0u8; URB_HEADER_LEN];
    tokio::time::timeout(std::time::Duration::from_secs(5), vhci.read_exact(&mut hdr))
        .await
        .expect("RET_SUBMIT zaman aşımı")
        .unwrap();
    let alen = u32::from_be_bytes(hdr[24..28].try_into().unwrap()) as usize;
    let mut full = hdr.to_vec();
    let mut data = vec![0u8; alen];
    vhci.read_exact(&mut data).await.unwrap();
    full.extend_from_slice(&data);
    let ret = decode_ret_submit(&full).unwrap();
    assert_eq!(ret.seqnum, 7);
    assert_eq!(ret.status, 0);
    assert_eq!(ret.actual_length, 18);
    assert_eq!(ret.data, device_descriptor(VID, PID));

    drop(vhci);
    let _ = client_task.await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_plain() {
    scenario(false, 0, None).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_zlib_auth() {
    scenario(false, 1, Some("gizli")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn e2e_tls_lz4_auth() {
    scenario(true, 2, Some("gizli")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wrong_password_rejected() {
    let usbip = mock_usbipd().await;
    let share_port = free_port();
    let sl = TcpListener::bind(("127.0.0.1", share_port)).await.unwrap();
    let cfg = ShareCfg {
        info: ShareInfo { name: BUSID.into(), busid: BUSID.into(), port: share_port, desc: String::new(), auth: true, crypt: false, compress: 0 },
        password: Some("dogru".into()),
        usbip,
    };
    tokio::spawn(async move {
        let _ = serve_share(sl, cfg).await;
    });
    let ccfg = ConnectCfg {
        remote: format!("127.0.0.1:{share_port}"),
        password: Some("yanlis".into()),
        crypt: false,
        listen: format!("127.0.0.1:{}", free_port()),
        local_busid: "1-1".into(),
    };
    let r = connect_once(&ccfg).await;
    assert!(r.is_err(), "yanlış parola kabul edilmemeli");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unknown_busid_fails() {
    let usbip = mock_usbipd().await;
    let share_port = free_port();
    let sl = TcpListener::bind(("127.0.0.1", share_port)).await.unwrap();
    let cfg = ShareCfg {
        info: ShareInfo { name: "yok".into(), busid: "9-9".into(), port: share_port, desc: String::new(), auth: false, crypt: false, compress: 0 },
        password: None,
        usbip,
    };
    tokio::spawn(async move {
        let _ = serve_share(sl, cfg).await;
    });
    let ccfg = ConnectCfg {
        remote: format!("127.0.0.1:{share_port}"),
        password: None,
        crypt: false,
        listen: format!("127.0.0.1:{}", free_port()),
        local_busid: "1-1".into(),
    };
    assert!(connect_once(&ccfg).await.is_err());
}

/// Paylaşım listesi (TCP 5473) ve keşif yanıtı (UDP 5474→5475) sınaması.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enumerate_and_discovery() {
    use usbnet_gate::server::{run_discovery, run_enumerate};
    use tokio::sync::RwLock;
    let shares = Arc::new(RwLock::new(vec![ShareInfo {
        name: "1-1".into(),
        busid: "1-1".into(),
        port: 3777,
        desc: "keşif".into(),
        auth: false,
        crypt: false,
        compress: 1,
    }]));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let en_port = l.local_addr().unwrap().port();
    let s2 = shares.clone();
    tokio::spawn(async move {
        let _ = run_enumerate(l, s2).await;
    });
    let got = usbnet_gate::client::enumerate(&format!("127.0.0.1:{en_port}")).await.unwrap();
    assert_eq!(got["shares"][0]["busid"], "1-1");
    assert_eq!(got["shares"][0]["port"], 3777);

    // keşif: sabit portlar (5474/5475) meşgulse atla
    let d = tokio::spawn(async move { run_discovery(shares).await });
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    if !d.is_finished() {
        let v = usbnet_gate::client::discover("0.0.0.0:0", 1).await.unwrap();
        assert!(!v.is_empty(), "keşif yanıtı gelmeli");
        assert_eq!(v[0]["data"]["shares"][0]["busid"], "1-1");
    }
    d.abort();
}
