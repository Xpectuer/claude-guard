use base64::{engine::general_purpose::STANDARD, Engine};
use guard_service::verify_established_loopback_connection_owned_by_pid;
use shared_types::{validate_domain, OPTIONAL_THIRD_PARTY_CLAUDE_HOSTS};
use std::{io, net::Ipv4Addr, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWriteExt, BufReader},
    net::TcpStream,
    sync::watch,
    time::{timeout, Instant},
};

pub struct Gateway {
    pub domains: Vec<String>,
    pub generation: u128,
    pub backend_port: u16,
    pub pid: u32,
    pub password: String,
}

#[derive(Clone, Copy)]
pub struct Proof {
    pub generation: u128,
    pub expires: Instant,
}

pub(super) fn allowed(host: &str, domains: &[String]) -> bool {
    validate_domain("CONNECT", host).is_ok()
        && host.parse::<std::net::IpAddr>().is_err()
        && domains.iter().any(|domain| {
            host == domain
                || (!OPTIONAL_THIRD_PARTY_CLAUDE_HOSTS.contains(&domain.as_str())
                    && host
                        .strip_suffix(domain)
                        .is_some_and(|prefix| prefix.ends_with('.')))
        })
}

pub(super) fn authorized(proof: Option<Proof>, generation: u128) -> bool {
    proof.is_some_and(|p| p.generation == generation && p.expires > Instant::now())
}

// Limit the whole head (including long unterminated lines) without consuming
// coalesced TLS bytes from the buffered stream.
async fn head<S: AsyncRead + Unpin>(r: &mut BufReader<S>) -> io::Result<Vec<u8>> {
    let mut buf = Vec::new();
    while buf.len() < 8192 {
        let left = (8192 - buf.len()) as u64;
        if (&mut *r).take(left).read_until(b'\n', &mut buf).await? == 0 {
            break;
        }
        if buf.ends_with(b"\r\n\r\n") {
            return Ok(buf);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "invalid proxy headers",
    ))
}

fn destination(head: &[u8], domains: &[String]) -> Result<String, u16> {
    let line = head.split(|&b| b == b'\n').next().unwrap_or_default();
    let text = std::str::from_utf8(line).map_err(|_| 400u16)?;
    let mut parts = text.trim_end_matches('\r').split(' ');
    if parts.next() != Some("CONNECT") {
        return Err(405);
    }
    let authority = parts.next().ok_or(400u16)?;
    if !matches!(parts.next(), Some("HTTP/1.1" | "HTTP/1.0")) || parts.next().is_some() {
        return Err(400);
    }
    let domain = authority.strip_suffix(":443").ok_or(403u16)?;
    let domain = domain
        .strip_suffix('.')
        .unwrap_or(domain)
        .to_ascii_lowercase();
    if !allowed(&domain, domains) {
        return Err(403);
    }
    Ok(domain)
}

async fn reject(client: &mut TcpStream, code: u16) {
    let reply =
        format!("HTTP/1.1 {code} Rejected\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    let _ = client.write_all(reply.as_bytes()).await;
}

async fn valid_until_revoked(mut rx: watch::Receiver<Option<Proof>>, generation: u128) {
    loop {
        let proof = *rx.borrow_and_update();
        if !authorized(proof, generation) {
            return;
        }
        let deadline = proof.unwrap().expires;
        tokio::select! {
            changed=rx.changed()=> if changed.is_err(){return;},
            _=tokio::time::sleep_until(deadline)=>return,
        }
    }
}

pub enum ConnectionEnd {
    Closed,
    RelayUnavailable,
}

pub async fn serve(
    client: TcpStream,
    gate: Arc<Gateway>,
    rx: watch::Receiver<Option<Proof>>,
) -> io::Result<ConnectionEnd> {
    let mut client = BufReader::new(client);
    let request = match timeout(Duration::from_secs(4), head(&mut client)).await {
        Ok(Ok(h)) => h,
        _ => {
            reject(client.get_mut(), 400).await;
            return Ok(ConnectionEnd::Closed);
        }
    };
    let host = match destination(&request, &gate.domains) {
        Ok(h) => h,
        Err(code) => {
            reject(client.get_mut(), code).await;
            return Ok(ConnectionEnd::Closed);
        }
    };
    if !authorized(*rx.borrow(), gate.generation) {
        reject(client.get_mut(), 503).await;
        return Ok(ConnectionEnd::Closed);
    }
    let open = async {
        let mut stream = TcpStream::connect((Ipv4Addr::LOCALHOST, gate.backend_port)).await?;
        // connect() can finish before the server has accepted its descriptor.
        let local_port = stream.local_addr()?.port();
        timeout(Duration::from_millis(250), async {
            loop {
                if verify_established_loopback_connection_owned_by_pid(
                    gate.backend_port,
                    local_port,
                    gate.pid,
                )
                .is_ok()
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .map_err(|_| io::Error::other("relay socket identity unconfirmed"))?;
        let basic = STANDARD.encode(format!("guard:{}", gate.password));
        stream.write_all(format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\nProxy-Authorization: Basic {basic}\r\n\r\n").as_bytes()).await?;
        let mut backend = BufReader::new(stream);
        let response = head(&mut backend).await?;
        if !response.starts_with(b"HTTP/1.1 200 ") && !response.starts_with(b"HTTP/1.0 200 ") {
            return Err(io::Error::other("relay refused"));
        }
        Ok::<_, io::Error>(backend)
    };
    let mut backend = match timeout(Duration::from_secs(8), open).await {
        Ok(Ok(b)) => b,
        _ => {
            reject(client.get_mut(), 502).await;
            return Ok(ConnectionEnd::RelayUnavailable);
        }
    };
    if !authorized(*rx.borrow(), gate.generation) {
        reject(client.get_mut(), 503).await;
        return Ok(ConnectionEnd::Closed);
    }
    tokio::select! {
        biased;
        _=valid_until_revoked(rx, gate.generation)=>Ok::<(),io::Error>(()),
        r=async {
            client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await?;
            tokio::io::copy_bidirectional(&mut client,&mut backend).await?;
            Ok(())
        }=>r,
    }?;
    Ok(ConnectionEnd::Closed)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn list_boundary_and_exact_third_party() {
        let list = vec!["claude.ai".into(), "js.stripe.com".into()];
        for h in ["claude.ai", "api.claude.ai", "js.stripe.com"] {
            assert!(allowed(h, &list));
        }
        for h in [
            "evilclaude.ai",
            "claude.ai.example",
            "x.js.stripe.com",
            "127.0.0.1",
            "a@claude.ai",
        ] {
            assert!(!allowed(h, &list));
        }
    }
    #[tokio::test]
    async fn current_generation_forwards_buffered_bytes_and_revocation_closes_tunnel() {
        let backend = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let gate = Arc::new(Gateway {
            domains: vec!["claude.ai".into()],
            generation: 7,
            backend_port: backend.local_addr().unwrap().port(),
            pid: std::process::id(),
            password: "fixture".into(),
        });
        let fake = tokio::spawn(async move {
            let (s, _) = backend.accept().await.unwrap();
            let mut s = BufReader::new(s);
            let h = head(&mut s).await.unwrap();
            assert!(h.starts_with(b"CONNECT api.claude.ai:443 HTTP/1.1\r\n"));
            s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            let mut body = [0; 4];
            s.read_exact(&mut body).await.unwrap();
            s.write_all(&body).await.unwrap();
            let mut rest = Vec::new();
            s.read_to_end(&mut rest).await.unwrap();
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = BufReader::new(
            TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap(),
        );
        let (s, _) = listener.accept().await.unwrap();
        let (tx, rx) = watch::channel(Some(Proof {
            generation: 7,
            expires: Instant::now() + Duration::from_secs(10),
        }));
        let worker = tokio::spawn(serve(s, gate, rx));
        client
            .write_all(b"CONNECT API.Claude.AI:443 HTTP/1.1\r\n\r\nping")
            .await
            .unwrap();
        assert!(head(&mut client)
            .await
            .unwrap()
            .starts_with(b"HTTP/1.1 200"));
        let mut echo = [0; 4];
        client.read_exact(&mut echo).await.unwrap();
        assert_eq!(&echo, b"ping");
        tx.send_replace(None);
        timeout(Duration::from_secs(2), worker)
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        fake.await.unwrap();
    }

    #[tokio::test]
    async fn missing_or_wrong_generation_rejects_before_upstream() {
        for proof in [
            None,
            Some(Proof {
                generation: 2,
                expires: Instant::now() + Duration::from_secs(3),
            }),
        ] {
            let (_, rx) = watch::channel(proof);
            let gate = Arc::new(Gateway {
                domains: vec!["claude.ai".into()],
                generation: 1,
                backend_port: 0,
                pid: 0,
                password: String::new(),
            });
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let mut c = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let (s, _) = listener.accept().await.unwrap();
            let worker = tokio::spawn(serve(s, gate, rx));
            c.write_all(b"CONNECT claude.ai:443 HTTP/1.1\r\n\r\n")
                .await
                .unwrap();
            let mut reply = String::new();
            c.read_to_string(&mut reply).await.unwrap();
            assert!(reply.starts_with("HTTP/1.1 503"));
            worker.await.unwrap().unwrap();
        }
    }
}
