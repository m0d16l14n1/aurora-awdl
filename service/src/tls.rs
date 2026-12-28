// SPDX-License-Identifier: GPL-2.0-only
//! A TLS connection for one thread, over a blocking socket that any other thread can end (`Stop`).

use std::io::{self, BufRead, IoSlice, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rustls::client::WantsClientCert;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, ring, verify_tls12_signature, verify_tls13_signature};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, ClientConnection, ConfigBuilder, Connection, DigitallySignedStruct, ServerConfig, ServerConnection, SignatureScheme};

use crate::cert::Cert;
use crate::sock::{self, Stop};

/// Read from the socket in one go. Over AWDL everything a burst brought is there at once.
const WIRE: usize = 256 << 10;

// It warns that it has no key exchange against quantum computers; the peers here do not ask for one.
#[allow(deprecated)]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(ring::default_provider())
}

fn unusable(e: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, format!("TLS: {e}"))
}

pub fn server_config(cert: &Cert) -> io::Result<Arc<ServerConfig>> {
    let config = ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions().map_err(unusable)?
        .with_no_client_auth().with_single_cert(cert.chain.clone(), cert.key.clone_key()).map_err(unusable)?;
    Ok(Arc::new(config))
}

/// AWDL peers sign their certificates themselves and make new ones when they like. Nothing in one says who
/// they are, so there is nothing to check, the signature under the handshake included.
#[derive(Debug)]
pub struct AnyCert;

/// Any certificate too, but the other side has to have its key: for those who say in another way which
/// certificate is theirs. With `AnyCert` somebody in the middle could show it as well.
#[derive(Debug)]
struct OwnCert(Arc<CryptoProvider>);

impl ServerCertVerifier for OwnCert {
    fn verify_server_cert(&self, _: &CertificateDer, _: &[CertificateDer], _: &ServerName, _: &[u8], _: UnixTime)
        -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, message: &[u8], cert: &CertificateDer, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls12_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn verify_tls13_signature(&self, message: &[u8], cert: &CertificateDer, dss: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        verify_tls13_signature(message, cert, dss, &self.0.signature_verification_algorithms)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

impl ServerCertVerifier for AnyCert {
    fn verify_server_cert(&self, _: &CertificateDer, _: &[CertificateDer], _: &ServerName, _: &[u8], _: UnixTime)
        -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(&self, _: &[u8], _: &CertificateDer, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(&self, _: &[u8], _: &CertificateDer, _: &DigitallySignedStruct) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        use SignatureScheme::*;
        vec![ECDSA_NISTP256_SHA256, ECDSA_NISTP384_SHA384, ECDSA_NISTP521_SHA512, ED25519, RSA_PSS_SHA256, RSA_PSS_SHA384,
             RSA_PSS_SHA512, RSA_PKCS1_SHA256, RSA_PKCS1_SHA384, RSA_PKCS1_SHA512]
    }
}

pub fn client_config() -> io::Result<Arc<ClientConfig>> {
    client_config_with(Arc::new(AnyCert))
}

/// For `peer_certificate`: what it says is true then
pub fn own_cert_config() -> io::Result<Arc<ClientConfig>> {
    client_config_with(Arc::new(OwnCert(provider())))
}

/// For a server that wants to see this certificate. Its own is not looked at.
pub fn client_config_showing(cert: &Cert) -> io::Result<Arc<ClientConfig>> {
    let builder = client_builder(Arc::new(AnyCert))?;
    Ok(finished(builder.with_client_auth_cert(cert.chain.clone(), cert.key.clone_key()).map_err(unusable)?))
}

fn client_config_with(verifier: Arc<dyn ServerCertVerifier>) -> io::Result<Arc<ClientConfig>> {
    Ok(finished(client_builder(verifier)?.with_no_client_auth()))
}

fn client_builder(verifier: Arc<dyn ServerCertVerifier>) -> io::Result<ConfigBuilder<ClientConfig, WantsClientCert>> {
    let builder = ClientConfig::builder_with_provider(provider()).with_safe_default_protocol_versions().map_err(unusable)?;
    Ok(builder.dangerous().with_custom_certificate_verifier(verifier))
}

fn finished(mut config: ClientConfig) -> Arc<ClientConfig> {
    config.enable_sni = false;
    // An iPhone shows its prompt only for a request on a connection of its own: do not tie two together
    config.resumption = rustls::client::Resumption::disabled();
    Arc::new(config)
}

/// What came of waiting for the other side
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Got {
    Data,
    /// Nothing within the time
    Idle,
    /// The connection is over, one way or another
    End,
}

/// Bytes off the socket, not decrypted yet
struct Wire {
    buf: Box<[u8]>,
    at: usize,
    end: usize,
}

impl Read for Wire {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = out.len().min(self.end - self.at);
        out[..n].copy_from_slice(&self.buf[self.at..self.at + n]);
        self.at += n;
        Ok(n)
    }
}

pub struct Tls {
    sock: TcpStream,
    conn: Connection,
    wire: Wire,
    stop: Arc<Stop>,
    end: bool,
    /// The link broke off
    lost: bool,
    /// How long nothing may go out while there is something to send
    patience: Duration,
    /// Bytes that went out
    sent: u64,
}

/// The other side was not heard of any more
pub fn link_lost() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "the connection to the other device was lost")
}

fn timed_out() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "timed out")
}

impl Tls {
    /// The server's side, with the handshake
    pub fn accept(sock: TcpStream, config: Arc<ServerConfig>, stop: Arc<Stop>, within: Duration) -> io::Result<Tls> {
        let mut conn = ServerConnection::new(config).map_err(unusable)?;
        conn.set_buffer_limit(None);
        Self::begin(sock, conn.into(), stop, within)
    }

    /// The client's side: connect, then the handshake. The error says which of the two failed: a connect that
    /// times out is the link, a handshake that does is the other device refusing us.
    pub fn connect(to: SocketAddr, config: Arc<ClientConfig>, stop: Arc<Stop>, within: Duration) -> io::Result<Tls> {
        let began = Instant::now();
        let sock = sock::connect(to, within, &stop).map_err(|e| {
            let text = format!("TCP connect to port {} failed after {:.1} s: {e}", to.port(), began.elapsed().as_secs_f64());
            io::Error::new(e.kind(), text)
        })?;
        let tcp = began.elapsed().as_secs_f64();
        let began = Instant::now();
        let mut conn = ClientConnection::new(config, ServerName::IpAddress(to.ip().into())).map_err(unusable)?;
        conn.set_buffer_limit(None);
        let tls = Self::begin(sock, conn.into(), stop, within).map_err(|e| {
            let text = format!("TLS handshake failed after {:.1} s (TCP was up): {e}", began.elapsed().as_secs_f64());
            io::Error::new(e.kind(), text)
        })?;
        log::debug!("Connected to port {}: TCP {tcp:.2} s, TLS {:.2} s ({:?})", to.port(), began.elapsed().as_secs_f64(),
                    tls.conn.protocol_version());
        Ok(tls)
    }

    fn begin(sock: TcpStream, conn: Connection, stop: Arc<Stop>, within: Duration) -> io::Result<Tls> {
        sock.set_nonblocking(true)?; // whoever sends may have to listen at the same time
        let mut t = Tls { sock, conn, wire: Wire { buf: vec![0; WIRE].into(), at: 0, end: 0 }, stop, end: false, lost: false, patience: within, sent: 0 };
        let until = Instant::now() + within;
        while t.conn.is_handshaking() {
            t.flush()?;
            if t.conn.is_handshaking() {
                match t.receive(Some(until.saturating_duration_since(Instant::now())))? {
                    Got::Data => t.decrypt()?,
                    Got::Idle => return Err(timed_out()),
                    Got::End => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the other side closed the connection")),
                }
            }
        }
        t.flush()?;
        Ok(t)
    }

    /// The certificate the other side has shown
    pub fn peer_certificate(&self) -> Option<&CertificateDer<'static>> {
        self.conn.peer_certificates()?.first()
    }

    /// It is over, and the other side did not end it: it was not heard of any more.
    pub fn lost(&self) -> bool {
        self.lost
    }

    /// An error of the socket. The system gives many names to a link that is gone, and says each only once.
    fn broke(&mut self, e: io::Error) -> io::Error {
        use io::ErrorKind::*;
        self.lost |= matches!(e.kind(), TimedOut | HostUnreachable | NetworkUnreachable | NetworkDown);
        if self.lost { link_lost() } else { e }
    }

    /// How long one write may stall
    pub fn set_write_timeout(&mut self, limit: Duration) {
        self.patience = limit;
    }

    /// Send what TLS has ready, as far as the socket takes it now. True: that was all.
    fn push(&mut self) -> io::Result<bool> {
        while self.conn.wants_write() {
            match self.conn.write_tls(&mut self.sock) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => self.sent += n as u64,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
                Err(e) => return Err(self.broke(e)),
            }
        }
        Ok(true)
    }

    /// Send all that TLS has ready
    fn flush(&mut self) -> io::Result<()> {
        while !self.push()? {
            let stop = &self.stop;
            if !sock::writable(&self.sock, self.patience, &|| stop.is_set())? {
                return Err(self.gave_up());
            }
        }
        Ok(())
    }

    fn gave_up(&self) -> io::Error {
        if self.stop.is_set() { sock::cancelled() } else { timed_out() }
    }

    /// Take in what the socket has
    fn receive(&mut self, timeout: Option<Duration>) -> io::Result<Got> {
        if self.wire.at < self.wire.end {
            return Ok(Got::Data);
        }
        let (stop, until) = (&self.stop, timeout.map(|t| Instant::now() + t));
        let n = loop {
            if !sock::readable(&self.sock, until.map(|u| u.saturating_duration_since(Instant::now())), &|| stop.is_set())? {
                return if stop.is_set() { Err(sock::cancelled()) } else { Ok(Got::Idle) };
            }
            match self.sock.read(&mut self.wire.buf) {
                Err(e) if matches!(e.kind(), io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock) => {}
                Err(e) => return Err(self.broke(e)),
                Ok(n) => break n,
            }
        };
        (self.wire.at, self.wire.end) = (0, n);
        Ok(if n == 0 { Got::End } else { Got::Data })
    }

    /// Decrypt the next piece of what came off the socket
    fn decrypt(&mut self) -> io::Result<()> {
        self.conn.read_tls(&mut self.wire)?;
        if let Err(e) = self.conn.process_new_packets() {
            let _ = self.push(); // tells the other side what was wrong
            return Err(unusable(e));
        }
        Ok(())
    }

    /// Take what is decrypted already
    fn decrypted(&mut self, out: &mut Vec<u8>) {
        let mut plain = self.conn.reader();
        loop {
            match plain.fill_buf() {
                Ok([]) => {
                    self.end = true; // said goodbye
                    break;
                }
                Ok(piece) => {
                    out.extend_from_slice(piece);
                    let n = piece.len();
                    plain.consume(n);
                }
                Err(_) => break, // nothing more for now
            }
        }
    }

    /// Append what comes next to `out`: at least one byte, unless it says otherwise. However the connection
    /// ended, it is `End` for good: what was sent before is what counts, and its length is known.
    pub fn read(&mut self, out: &mut Vec<u8>, timeout: Option<Duration>) -> Got {
        let before = out.len();
        let until = timeout.map(|t| Instant::now() + t);
        // The end of the handshake may have brought the first of it along
        self.decrypted(out);
        while !self.end && out.len() == before {
            match self.receive(until.map(|u| u.saturating_duration_since(Instant::now()))) {
                Ok(Got::Data) => {}
                Ok(Got::Idle) => return Got::Idle,
                Ok(Got::End) | Err(_) => self.end = true,
            }
            while self.wire.at < self.wire.end && !self.end {
                self.end = self.decrypt().is_err();
                self.decrypted(out);
            }
            if !self.end {
                self.end = self.push().is_err(); // what TLS has to say to that; the rest goes with what we send next
            }
        }
        if out.len() > before { Got::Data } else { Got::End }
    }

    /// Send these pieces as one
    pub fn write(&mut self, parts: &[&[u8]]) -> io::Result<()> {
        self.queue(parts)?;
        self.flush()
    }

    /// Send these pieces as one, and listen meanwhile: what comes is appended to `heard`. False once it is
    /// `enough`, or the other side is gone: then the rest stays here.
    pub fn write_while(&mut self, parts: &[&[u8]], heard: &mut Vec<u8>, enough: &mut dyn FnMut(&[u8]) -> bool) -> io::Result<bool> {
        self.queue(parts)?;
        let mut until = Instant::now() + self.patience;
        loop {
            let before = self.sent; // reading sends as well
            match self.read(heard, Some(Duration::ZERO)) {
                Got::Data if enough(heard) => return Ok(false),
                Got::End => return Ok(false),
                _ => {}
            }
            if self.push()? {
                return Ok(true);
            }
            if self.sent > before {
                until = Instant::now() + self.patience;
            } else if Instant::now() >= until {
                return Err(self.gave_up()); // it may go on sending for ever without reading
            }
            let stop = &self.stop;
            if !sock::ready(&self.sock, until.saturating_duration_since(Instant::now()), &|| stop.is_set())? {
                return Err(self.gave_up());
            }
        }
    }

    fn queue(&mut self, parts: &[&[u8]]) -> io::Result<()> {
        if self.stop.is_set() {
            return Err(sock::cancelled());
        }
        let slices: Vec<IoSlice> = parts.iter().map(|p| IoSlice::new(p)).collect();
        // Without a limit on its buffer it takes all of it
        let n = self.conn.writer().write_vectored(&slices)?;
        debug_assert_eq!(n, parts.iter().map(|p| p.len()).sum::<usize>());
        Ok(())
    }
}

impl Drop for Tls {
    fn drop(&mut self) {
        // `Stop` has a second handle to the socket: without this the other side would not see us go
        self.stop.forget();
        let _ = self.sock.shutdown(std::net::Shutdown::Write);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::server::{ClientHello, ResolvesServerCert};
    use rustls::sign::CertifiedKey;

    /// Shows a certificate that is somebody else's
    #[derive(Debug)]
    struct Borrowed(Arc<CertifiedKey>);

    impl ResolvesServerCert for Borrowed {
        fn resolve(&self, _: ClientHello) -> Option<Arc<CertifiedKey>> {
            Some(self.0.clone())
        }
    }

    #[test]
    fn a_borrowed_certificate() {
        let (theirs, own) = (Cert::make("theirs").unwrap(), Cert::make("own").unwrap());
        let key = ring::sign::any_supported_type(&own.key).unwrap();
        let borrowed = CertifiedKey::new(theirs.chain.clone(), key);
        let borrowed = ServerConfig::builder_with_provider(provider()).with_safe_default_protocol_versions().unwrap()
            .with_no_client_auth().with_cert_resolver(Arc::new(Borrowed(Arc::new(borrowed))));
        let within = Duration::from_secs(5);
        let shown = |server: Arc<ServerConfig>, client: Arc<ClientConfig>| {
            let listener = std::net::TcpListener::bind("[::1]:0").unwrap();
            let to = listener.local_addr().unwrap();
            let far = std::thread::spawn(move || Tls::accept(listener.accept().unwrap().0, server, Arc::default(), within).is_ok());
            let tls = Tls::connect(to, client, Arc::default(), within).map(|t| t.peer_certificate().cloned().unwrap());
            far.join().unwrap();
            tls
        };
        assert_eq!(shown(server_config(&theirs).unwrap(), own_cert_config().unwrap()).unwrap(), theirs.chain[0]);
        let borrowed = Arc::new(borrowed);
        assert_eq!(shown(borrowed.clone(), client_config().unwrap()).unwrap(), theirs.chain[0]);
        assert!(shown(borrowed, own_cert_config().unwrap()).is_err());
    }

    /// The system gives up on somebody who takes nothing: that is no goodbye of theirs.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_link_that_is_gone() {
        use std::os::fd::AsRawFd;
        let listener = std::net::TcpListener::bind("[::1]:0").unwrap();
        let to = listener.local_addr().unwrap();
        let within = Duration::from_secs(20);
        let far = std::thread::spawn(move || {
            Tls::accept(listener.accept().unwrap().0, server_config(&Cert::make("far").unwrap()).unwrap(), Arc::default(), within).unwrap()
        });
        let mut tls = Tls::connect(to, client_config().unwrap(), Arc::default(), within).unwrap();
        let far = far.join().unwrap();
        let ms: libc::c_int = 300;
        // SAFETY: the number it points to is there, and of this size
        let set = unsafe { libc::setsockopt(tls.sock.as_raw_fd(), libc::IPPROTO_TCP, libc::TCP_USER_TIMEOUT, (&raw const ms).cast(), size_of_val(&ms) as u32) };
        assert_eq!(set, 0);
        let (piece, mut heard) = (vec![0; 1 << 20], Vec::new());
        let end = loop {
            match tls.write_while(&[&piece], &mut heard, &mut |_| false) {
                Ok(true) => {}
                other => break other,
            }
        };
        assert!(tls.lost(), "{end:?}");
        assert!(end.as_ref().is_ok_and(|on| !on) || end.as_ref().is_err_and(|e| e.kind() == io::ErrorKind::TimedOut), "{end:?}");
        // and one who does say goodbye
        drop(tls);
        let mut far = far;
        while far.read(&mut heard, Some(within)) == Got::Data {
            heard.clear();
        }
        assert!(!far.lost());
    }

    /// Somebody who sends all the time and reads a little now and then
    #[cfg(target_os = "linux")]
    #[test]
    fn one_who_talks_and_listens() {
        let listener = std::net::TcpListener::bind("[::1]:0").unwrap();
        let to = listener.local_addr().unwrap();
        let far = std::thread::spawn(move || {
            let mut tls = Tls::connect(to, client_config().unwrap(), Arc::default(), Duration::from_secs(5)).unwrap();
            let mut heard = Vec::new();
            while heard.len() < 64 << 20 && tls.read(&mut heard, None) == Got::Data {
                for _ in 0..20 {
                    let _ = tls.write(&[b"more"]);
                    std::thread::sleep(Duration::from_micros(500));
                }
            }
            heard.len()
        });
        let config = server_config(&Cert::make("own").unwrap()).unwrap();
        let mut tls = Tls::accept(listener.accept().unwrap().0, config, Arc::default(), Duration::from_secs(5)).unwrap();
        tls.set_write_timeout(Duration::from_millis(1000));
        assert!(tls.write_while(&[&vec![0; 64 << 20]], &mut Vec::new(), &mut |_| false).unwrap());
        while tls.read(&mut Vec::new(), None) == Got::Data {}
        assert_eq!(far.join().unwrap(), 64 << 20);
    }

    /// Somebody who sends all the time and reads nothing
    #[test]
    fn one_who_only_talks() {
        let listener = std::net::TcpListener::bind("[::1]:0").unwrap();
        let to = listener.local_addr().unwrap();
        let far = std::thread::spawn(move || {
            let mut tls = Tls::connect(to, client_config().unwrap(), Arc::default(), Duration::from_secs(5)).unwrap();
            while tls.write(&[&[0; 1 << 16]]).is_ok() {}
        });
        let config = server_config(&Cert::make("own").unwrap()).unwrap();
        let mut tls = Tls::accept(listener.accept().unwrap().0, config, Arc::default(), Duration::from_secs(5)).unwrap();
        tls.set_write_timeout(Duration::from_millis(100));
        let start = Instant::now();
        let got = tls.write_while(&[&vec![0; 32 << 20]], &mut Vec::new(), &mut |_| {
            std::thread::sleep(Duration::from_millis(5)); // so that there is always more
            start.elapsed().as_secs() >= 2
        });
        assert_eq!(got.unwrap_err().kind(), io::ErrorKind::TimedOut);
        drop(tls);
        far.join().unwrap();
    }
}
