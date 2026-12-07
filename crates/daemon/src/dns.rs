use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use anyhow::{Context, Result};
use foss_accountability_core::classifier::EventCategory;
use foss_accountability_core::config::{BlockResponse, DnsMode};
use foss_accountability_core::stage1::DnsDecision;
use foss_accountability_core::storage::{EventSource, EventType};
use hickory_proto::op::{Message, MessageType, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA};
use hickory_proto::rr::{RData, Record, RecordType};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::watch;
use tokio::time::timeout;
use tracing::{debug, error, info, warn};

use crate::state::DaemonState;

const MAX_UDP_PACKET: usize = 4096;

pub async fn run_dns_server(
    state: Arc<DaemonState>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let listen_addr: SocketAddr = state
        .config
        .dns
        .listen_addr
        .parse()
        .with_context(|| format!("invalid dns.listen_addr: {}", state.config.dns.listen_addr))?;

    let udp_socket = Arc::new(
        UdpSocket::bind(listen_addr)
            .await
            .with_context(|| format!("failed to bind UDP DNS listener on {listen_addr}"))?,
    );
    let tcp_listener = TcpListener::bind(listen_addr)
        .await
        .with_context(|| format!("failed to bind TCP DNS listener on {listen_addr}"))?;

    info!(
        listen = %listen_addr,
        upstream = %state.config.dns.upstream_addr,
        mode = ?state.config.dns.mode,
        "local DNS proxy listening (UDP + TCP)"
    );

    let mut udp_shutdown = shutdown.clone();
    let udp_state = Arc::clone(&state);
    let udp_task = tokio::spawn(async move {
        let mut buf = vec![0u8; MAX_UDP_PACKET];
        loop {
            tokio::select! {
                _ = udp_shutdown.changed() => {
                    if *udp_shutdown.borrow() {
                        break;
                    }
                }
                recv = udp_socket.recv_from(&mut buf) => {
                    match recv {
                        Ok((len, peer)) => {
                            let packet = buf[..len].to_vec();
                            let socket = Arc::clone(&udp_socket);
                            let st = Arc::clone(&udp_state);
                            tokio::spawn(async move {
                                if let Some(resp) = handle_dns_packet(&st, &packet, false).await
                                    && let Err(e) = socket.send_to(&resp, peer).await
                                {
                                    warn!(peer = %peer, error = %e, "failed to send UDP DNS response");
                                }
                            });
                        }
                        Err(e) => {
                            error!(error = %e, "UDP DNS recv error");
                        }
                    }
                }
            }
        }
    });

    let tcp_state = Arc::clone(&state);
    let tcp_task = tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown.changed() => {
                    if *shutdown.borrow() {
                        break;
                    }
                }
                accepted = tcp_listener.accept() => {
                    match accepted {
                        Ok((stream, peer)) => {
                            let st = Arc::clone(&tcp_state);
                            tokio::spawn(async move {
                                if let Err(e) = handle_tcp_client(st, stream).await {
                                    debug!(peer = %peer, error = %e, "TCP DNS session ended");
                                }
                            });
                        }
                        Err(e) => {
                            error!(error = %e, "TCP DNS accept error");
                        }
                    }
                }
            }
        }
    });

    let _ = tokio::join!(udp_task, tcp_task);
    info!("local DNS proxy stopped");
    Ok(())
}

async fn handle_tcp_client(state: Arc<DaemonState>, mut stream: TcpStream) -> Result<()> {
    let mut len_buf = [0u8; 2];
    stream.read_exact(&mut len_buf).await?;
    let msg_len = u16::from_be_bytes(len_buf) as usize;
    if msg_len == 0 || msg_len > 65535 {
        return Ok(());
    }

    let mut packet = vec![0u8; msg_len];
    stream.read_exact(&mut packet).await?;

    if let Some(resp) = handle_dns_packet(&state, &packet, true).await {
        let resp_len = u16::try_from(resp.len()).unwrap_or(u16::MAX);
        stream.write_all(&resp_len.to_be_bytes()).await?;
        stream.write_all(&resp[..resp_len as usize]).await?;
    }
    Ok(())
}

pub async fn handle_dns_packet(
    state: &Arc<DaemonState>,
    raw_query: &[u8],
    use_tcp: bool,
) -> Option<Vec<u8>> {
    state
        .metrics
        .dns_queries_total
        .fetch_add(1, Ordering::Relaxed);

    let query = match Message::from_vec(raw_query) {
        Ok(m) => m,
        Err(e) => {
            debug!(error = %e, "ignoring malformed DNS packet");
            return None;
        }
    };

    let qname = query
        .queries()
        .first()
        .map(|q| q.name().to_ascii())
        .unwrap_or_default();

    let decision = state.stage1.evaluate_dns(&qname);

    match decision {
        DnsDecision::Excluded => {
            state
                .metrics
                .dns_queries_excluded
                .fetch_add(1, Ordering::Relaxed);
            return forward_to_upstream(state, raw_query, &query, use_tcp).await;
        }
        DnsDecision::Blocked { matched_domain } => {
            let action = match state.config.dns.mode {
                DnsMode::Block => "dns_blocked",
                DnsMode::LogOnly => "dns_logged",
            };

            // Record asynchronously so DNS response latency stays minimal.
            let storage = Arc::clone(&state.storage);
            let logged_domain = matched_domain.clone();
            tokio::task::spawn_blocking(move || {
                let _ = storage.record_event(
                    EventSource::Dns,
                    EventType::Flagged,
                    Some(&logged_domain),
                    EventCategory::Blocklist,
                    1.0,
                    action,
                    "matched local blocklist",
                );
            });

            if state.config.dns.mode == DnsMode::Block {
                state
                    .metrics
                    .dns_queries_blocked
                    .fetch_add(1, Ordering::Relaxed);
                debug!(domain = %matched_domain, "blocking DNS query (opt-in friction)");
                return build_blocked_response(&query, state.config.dns.block_response);
            }
        }
        DnsDecision::KeywordHit { keywords } => {
            let storage = Arc::clone(&state.storage);
            let domain = qname.trim_end_matches('.').to_ascii_lowercase();
            tokio::task::spawn_blocking(move || {
                let _ = storage.enqueue_snippet(
                    EventSource::Dns,
                    &domain,
                    "",
                    "",
                    &keywords,
                    false,
                );
            });
        }
        DnsDecision::Watchlist { .. } | DnsDecision::Clean => {}
    }

    forward_to_upstream(state, raw_query, &query, use_tcp).await
}

fn build_blocked_response(query: &Message, policy: BlockResponse) -> Option<Vec<u8>> {
    let mut resp = Message::new();
    resp.set_id(query.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(query.op_code());
    resp.set_recursion_desired(query.recursion_desired());
    resp.set_recursion_available(true);

    for q in query.queries() {
        resp.add_query(q.clone());
    }

    match policy {
        BlockResponse::Nxdomain => {
            resp.set_response_code(ResponseCode::NXDomain);
        }
        BlockResponse::ZeroIp => {
            resp.set_response_code(ResponseCode::NoError);
            if let Some(q) = query.queries().first() {
                match q.query_type() {
                    RecordType::A => {
                        let rec = Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::A(A(Ipv4Addr::UNSPECIFIED)),
                        );
                        resp.add_answer(rec);
                    }
                    RecordType::AAAA => {
                        let rec = Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::AAAA(AAAA(Ipv6Addr::UNSPECIFIED)),
                        );
                        resp.add_answer(rec);
                    }
                    _ => {
                        resp.set_response_code(ResponseCode::NXDomain);
                    }
                }
            }
        }
    }

    resp.to_vec().ok()
}

fn build_servfail_response(query: &Message) -> Option<Vec<u8>> {
    let mut resp = Message::new();
    resp.set_id(query.id());
    resp.set_message_type(MessageType::Response);
    resp.set_op_code(query.op_code());
    resp.set_recursion_desired(query.recursion_desired());
    resp.set_recursion_available(true);
    resp.set_response_code(ResponseCode::ServFail);
    for q in query.queries() {
        resp.add_query(q.clone());
    }
    resp.to_vec().ok()
}

async fn forward_to_upstream(
    state: &Arc<DaemonState>,
    raw_query: &[u8],
    parsed_query: &Message,
    use_tcp: bool,
) -> Option<Vec<u8>> {
    let upstream: SocketAddr = match state.config.dns.upstream_addr.parse() {
        Ok(addr) => addr,
        Err(e) => {
            error!(upstream = %state.config.dns.upstream_addr, error = %e, "invalid upstream DNS address");
            return build_servfail_response(parsed_query);
        }
    };
    let io_timeout = Duration::from_millis(state.config.dns.upstream_timeout_ms);

    let result = if use_tcp {
        forward_tcp(upstream, raw_query, io_timeout).await
    } else {
        forward_udp(upstream, raw_query, io_timeout).await
    };

    match result {
        Ok(bytes) => Some(bytes),
        Err(e) => {
            warn!(upstream = %upstream, error = %e, "upstream DNS forwarding failed");
            build_servfail_response(parsed_query)
        }
    }
}

async fn forward_udp(upstream: SocketAddr, raw_query: &[u8], io_timeout: Duration) -> Result<Vec<u8>> {
    let bind_addr = if upstream.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let sock = UdpSocket::bind(bind_addr).await?;
    sock.connect(upstream).await?;
    timeout(io_timeout, sock.send(raw_query)).await??;

    let mut buf = vec![0u8; MAX_UDP_PACKET];
    let len = timeout(io_timeout, sock.recv(&mut buf)).await??;
    buf.truncate(len);
    Ok(buf)
}

async fn forward_tcp(upstream: SocketAddr, raw_query: &[u8], io_timeout: Duration) -> Result<Vec<u8>> {
    let mut stream = timeout(io_timeout, TcpStream::connect(upstream)).await??;
    let len = u16::try_from(raw_query.len()).context("DNS TCP query exceeds 65535 bytes")?;
    timeout(io_timeout, async {
        stream.write_all(&len.to_be_bytes()).await?;
        stream.write_all(raw_query).await?;
        let mut resp_len_buf = [0u8; 2];
        stream.read_exact(&mut resp_len_buf).await?;
        let resp_len = u16::from_be_bytes(resp_len_buf) as usize;
        let mut resp = vec![0u8; resp_len];
        stream.read_exact(&mut resp).await?;
        Ok::<Vec<u8>, anyhow::Error>(resp)
    })
    .await?
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Utc;
    use foss_accountability_core::classifier::ContextAwareScorer;
    use foss_accountability_core::config::Config;
    use foss_accountability_core::stage1::Stage1Engine;
    use foss_accountability_core::storage::Storage;
    use hickory_proto::op::Query;
    use hickory_proto::rr::Name;
    use std::str::FromStr;

    fn make_a_query(domain: &str) -> Vec<u8> {
        let mut msg = Message::new();
        msg.set_id(0x4242);
        msg.set_message_type(MessageType::Query);
        msg.set_recursion_desired(true);
        msg.add_query(Query::query(Name::from_str(domain).unwrap(), RecordType::A));
        msg.to_vec().unwrap()
    }

    #[tokio::test]
    async fn blocks_flagged_domains_and_forwards_clean_or_excluded_domains() {
        // Spin up a local mock upstream DNS server that always replies 93.184.216.34.
        let mock_upstream = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = mock_upstream.local_addr().unwrap();

        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            loop {
                if let Ok((n, peer)) = mock_upstream.recv_from(&mut buf).await
                    && let Ok(req) = Message::from_vec(&buf[..n])
                {
                    let mut resp = Message::new();
                    resp.set_id(req.id());
                    resp.set_message_type(MessageType::Response);
                    resp.set_response_code(ResponseCode::NoError);
                    if let Some(q) = req.queries().first() {
                        resp.add_query(q.clone());
                        resp.add_answer(Record::from_rdata(
                            q.name().clone(),
                            60,
                            RData::A(A(Ipv4Addr::new(93, 184, 216, 34))),
                        ));
                    }
                    let _ = mock_upstream.send_to(&resp.to_vec().unwrap(), peer).await;
                }
            }
        });

        let mut cfg = Config::default();
        cfg.filters.blocklist_sources.clear();
        cfg.dns.upstream_addr = upstream_addr.to_string();
        cfg.dns.mode = DnsMode::Block;
        cfg.dns.block_response = BlockResponse::ZeroIp;
        cfg.filters.blocked_domains = vec!["blocked-demo.example".into()];
        cfg.privacy.excluded_domains = vec!["chase.com".into()];

        let state = Arc::new(DaemonState {
            started_at: Utc::now(),
            stage1: Stage1Engine::from_config(&cfg).unwrap(),
            storage: Arc::new(Storage::open_in_memory().unwrap()),
            classifier: Arc::new(ContextAwareScorer),
            config: cfg,
            metrics: Default::default(),
        });

        // 1. Blocked domain -> synthesized 0.0.0.0 response
        let blocked_raw = handle_dns_packet(&state, &make_a_query("sub.blocked-demo.example."), false)
            .await
            .unwrap();
        let blocked_msg = Message::from_vec(&blocked_raw).unwrap();
        assert_eq!(blocked_msg.response_code(), ResponseCode::NoError);
        assert_eq!(
            blocked_msg.answers()[0].data(),
            Some(&RData::A(A(Ipv4Addr::UNSPECIFIED)))
        );

        // 2. Excluded domain -> forwarded cleanly with zero logging
        let excl_raw = handle_dns_packet(&state, &make_a_query("login.chase.com."), false)
            .await
            .unwrap();
        let excl_msg = Message::from_vec(&excl_raw).unwrap();
        assert_eq!(
            excl_msg.answers()[0].data(),
            Some(&RData::A(A(Ipv4Addr::new(93, 184, 216, 34))))
        );

        // 3. Clean domain -> forwarded cleanly
        let clean_raw = handle_dns_packet(&state, &make_a_query("kernel.org."), false)
            .await
            .unwrap();
        let clean_msg = Message::from_vec(&clean_raw).unwrap();
        assert_eq!(
            clean_msg.answers()[0].data(),
            Some(&RData::A(A(Ipv4Addr::new(93, 184, 216, 34))))
        );

        assert_eq!(state.metrics.dns_queries_blocked.load(Ordering::Relaxed), 1);
        assert_eq!(state.metrics.dns_queries_excluded.load(Ordering::Relaxed), 1);
    }
}
