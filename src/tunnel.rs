//! Tünel katmanı — çerçeveli, sıkıştırmalı, opsiyonel TLS'li akış + relay.

use crate::proto::*;
use anyhow::{anyhow, bail, Context, Result};
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// TLS/çıplak akışları tek tiple taşımak için.
pub trait Transport: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Transport for T {}
pub type BoxStream = Box<dyn Transport>;

pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    static INIT: std::sync::Once = std::sync::Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    Arc::new(rustls::crypto::ring::default_provider())
}

mod danger {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::crypto::{verify_tls12_signature, verify_tls13_signature, CryptoProvider};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{DigitallySignedStruct, SignatureScheme};
    use std::sync::Arc;

    /// Sertifika içeriği doğrulanmaz: güvenlik parola kanıtından (HMAC) gelir.
    #[derive(Debug)]
    pub struct AcceptAny(Arc<CryptoProvider>);
    impl AcceptAny {
        pub fn new(p: Arc<CryptoProvider>) -> Self {
            Self(p)
        }
    }
    impl ServerCertVerifier for AcceptAny {
        fn verify_server_cert(
            &self, _e: &CertificateDer<'_>, _i: &[CertificateDer<'_>], _n: &ServerName<'_>,
            _o: &[u8], _t: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls12_signature(m, c, d, &self.0.signature_verification_algorithms)
        }
        fn verify_tls13_signature(
            &self, m: &[u8], c: &CertificateDer<'_>, d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            verify_tls13_signature(m, c, d, &self.0.signature_verification_algorithms)
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            self.0.signature_verification_algorithms.supported_schemes()
        }
    }
}

fn self_signed() -> Result<(Vec<rustls_pki_types::CertificateDer<'static>>, rustls_pki_types::PrivateKeyDer<'static>)> {
    let cert = rcgen::generate_simple_self_signed(vec!["usbnet-gate".to_string()])?;
    let cert_der = rustls_pki_types::CertificateDer::from(cert.cert.der().to_vec());
    let key = rustls_pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    Ok((vec![cert_der], rustls_pki_types::PrivateKeyDer::Pkcs8(key)))
}

pub fn tls_acceptor() -> Result<TlsAcceptor> {
    let p = provider();
    let (certs, key) = self_signed()?;
    let mut cfg = rustls::ServerConfig::builder_with_provider(p)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("TLS1.3 sunucu")?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    cfg.alpn_protocols = vec![b"usbnet-gate/1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(cfg)))
}

pub fn tls_connector() -> Result<TlsConnector> {
    let p = provider();
    let mut cfg = rustls::ClientConfig::builder_with_provider(p.clone())
        .with_protocol_versions(&[&rustls::version::TLS13])
        .context("TLS1.3 istemci")?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(danger::AcceptAny::new(p)))
        .with_no_client_auth();
    cfg.alpn_protocols = vec![b"usbnet-gate/1".to_vec()];
    Ok(TlsConnector::from(Arc::new(cfg)))
}

pub async fn tls_wrap_server(stream: tokio::net::TcpStream) -> Result<BoxStream> {
    let acc = tls_acceptor()?;
    let s = acc.accept(stream).await.context("TLS el sıkışma")?;
    Ok(Box::new(s))
}

pub async fn tls_wrap_client(host: &str, stream: tokio::net::TcpStream) -> Result<BoxStream> {
    let con = tls_connector()?;
    let name = rustls_pki_types::ServerName::try_from(host.to_string())
        .unwrap_or_else(|_| rustls_pki_types::ServerName::try_from("usbnet-gate".to_string()).unwrap());
    let s = con.connect(name, stream).await.context("TLS el sıkışma")?;
    Ok(Box::new(s))
}

// ---------------------------------------------------------------------------
// Çerçeve yazıcı / okuyucu
// ---------------------------------------------------------------------------

pub struct TunnelWriter<W: AsyncWrite + Unpin> {
    w: W,
    pub flags: Flags,
    seq: u32,
}

pub struct TunnelReader<R: AsyncRead + Unpin> {
    r: R,
    dec: FrameDecoder,
    pending: VecDeque<Frame>,
}

impl<W: AsyncWrite + Unpin> TunnelWriter<W> {
    pub fn new(w: W, flags: Flags) -> Self {
        Self { w, flags, seq: 0 }
    }

    pub async fn send(&mut self, kind: u8, payload: &[u8]) -> Result<()> {
        let (fl, data) = compress_payload(&self.flags, payload);
        self.seq = self.seq.wrapping_add(1);
        let f = Frame { kind, flags: fl, seq: self.seq, payload: data };
        self.w.write_all(&encode_frame(&f)).await?;
        self.w.flush().await?;
        Ok(())
    }

    pub async fn into_inner(mut self) -> Result<W> {
        self.w.flush().await?;
        Ok(self.w)
    }
}

impl<R: AsyncRead + Unpin> TunnelReader<R> {
    pub fn new(r: R) -> Self {
        Self { r, dec: FrameDecoder::default(), pending: VecDeque::new() }
    }

    pub async fn recv(&mut self) -> Result<Frame> {
        loop {
            if let Some(f) = self.pending.pop_front() {
                return Ok(f);
            }
            let mut buf = [0u8; 32 * 1024];
            let n = self.r.read(&mut buf).await?;
            if n == 0 {
                bail!("tünel kapandı");
            }
            self.dec.push(&buf[..n]);
            for f in self.dec.take_frames()? {
                let payload = decompress_payload(f.flags, &f.payload)?;
                self.pending.push_back(Frame { kind: f.kind, flags: 0, seq: f.seq, payload });
            }
        }
    }

    /// Tamponda kalan çerçeve var mı? (relay'e geçerken bayt kaybını engellemek için.)
    pub fn has_pending(&self) -> bool {
        !self.pending.is_empty()
    }
}

/// Çerçeve tüneline başlık yazmadan doğrudan ham bayt okuyucu döndürür.
/// (El sıkışmadan sonra ilk çerçeveyi okumak için kullanılır.)
pub async fn read_frame_from<S: AsyncRead + Unpin>(r: &mut S) -> Result<Frame> {
    let mut dec = FrameDecoder::default();
    let mut buf = [0u8; 4096];
    loop {
        let n = r.read(&mut buf).await?;
        if n == 0 {
            bail!("tünel kapandı (çerçeve bekleniyordu)");
        }
        dec.push(&buf[..n]);
        let frames = dec.take_frames()?;
        if let Some(f) = frames.into_iter().next() {
            let payload = decompress_payload(f.flags, &f.payload)?;
            return Ok(Frame { kind: f.kind, flags: 0, seq: f.seq, payload });
        }
    }
}

pub fn write_frame_to<W: AsyncWrite + Unpin>(_w: &mut W, flags: &Flags, kind: u8, payload: &[u8]) -> Result<Vec<u8>> {
    let (fl, data) = compress_payload(flags, payload);
    Ok(encode_frame(&Frame { kind, flags: fl, seq: 1, payload: data }))
}

// ---------------------------------------------------------------------------
// Relay: yerel USB/IP akışı ↔ tünel
// ---------------------------------------------------------------------------

async fn relay_core<R, W, T>(mut tr: TunnelReader<R>, tw: TunnelWriter<W>, local: T) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (lr, lw) = tokio::io::split(local);
    let mut lr = lr;
    let mut lw = lw;
    let tw = Arc::new(tokio::sync::Mutex::new(tw));
    let tw_up = tw.clone();
    let tw_down = tw.clone();

    let up = async move {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = lr.read(&mut buf).await?;
            if n == 0 {
                let _ = tw_up.lock().await.send(KIND_BYE, &[]).await;
                return Ok::<(), anyhow::Error>(());
            }
            tw_up.lock().await.send(KIND_SUBMIT, &buf[..n]).await?;
        }
    };
    let down = async move {
        loop {
            let f = tr.recv().await?;
            match f.kind {
                KIND_SUBMIT => {
                    lw.write_all(&f.payload).await?;
                    lw.flush().await?;
                }
                KIND_PING => {
                    tw_down.lock().await.send(KIND_PONG, &f.payload).await?;
                }
                KIND_BYE => return Ok::<(), anyhow::Error>(()),
                _ => {}
            }
        }
    };
    tokio::pin!(up);
    tokio::pin!(down);
    match tokio::select! { r = &mut up => r, r = &mut down => r } {
        Ok(()) => Ok(()),
        Err(e) if e.to_string().contains("tünel kapandı") => Ok(()),
        Err(e) => Err(e),
    }
}

pub async fn relay_streams<S, T>(stream: S, flags: Flags, local: T) -> Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
    T: AsyncRead + AsyncWrite + Unpin,
{
    let (sr, sw) = tokio::io::split(stream);
    relay_core(TunnelReader::new(sr), TunnelWriter::new(sw, flags), local).await
}

pub fn addr_err(ctx: &str, e: std::io::Error) -> anyhow::Error {
    anyhow!("{ctx}: {e}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn tunnel_roundtrip_zlib_and_lz4() {
        for ct in [1u8, 2] {
            let (a, b) = tokio::io::duplex(1 << 20);
            let flags = Flags { auth: false, compress: true, compress_type: ct };
            let mut wa = TunnelWriter::new(a, flags.clone());
            let mut rb = TunnelReader::new(b);
            let payload: Vec<u8> = (0..20_000).map(|i| (i % 253) as u8).collect();
            tokio::spawn(async move {
                wa.send(KIND_SUBMIT, &payload).await.unwrap();
                wa.send(KIND_PING, b"selam").await.unwrap();
            });
            let f = rb.recv().await.unwrap();
            assert_eq!(f.kind, KIND_SUBMIT);
            assert_eq!(f.payload.len(), 20_000);
            let p = rb.recv().await.unwrap();
            assert_eq!(p.payload, b"selam");
        }
    }

    #[tokio::test]
    async fn relay_echo() {
        // tünel ucu: gelen her SUBMIT'i geri yansıtan sunucu
        let (c, s) = tokio::io::duplex(1 << 16);
        let flags = Flags::default();
        let srv = tokio::spawn(async move {
            let (sr, sw) = tokio::io::split(s);
            let mut tw = TunnelWriter::new(sw, Flags::default());
            let mut tr = TunnelReader::new(sr);
            let f = tr.recv().await.unwrap();
            tw.send(KIND_SUBMIT, &f.payload).await.unwrap();
        });
        let (lc, mut lr) = tokio::io::duplex(1 << 16);
        let cl = tokio::spawn(async move { relay_streams(c, flags, lc).await });
        use tokio::io::AsyncWriteExt;
        lr.write_all(b"dunya").await.unwrap();
        let mut buf = [0u8; 5];
        tokio::io::AsyncReadExt::read_exact(&mut lr, &mut buf).await.unwrap();
        assert_eq!(&buf, b"dunya");
        drop(lr);
        let _ = cl.await;
        let _ = srv.await;
    }
}
