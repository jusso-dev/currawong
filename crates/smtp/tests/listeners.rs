//! Listeners on IPv4 and IPv6 addresses.
use currawong_core::config::{ListenerConfig, ListenerMode, ListenerRole};
use currawong_smtp::server::listen;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use tokio::net::{TcpListener, TcpStream};

const V4: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);
const V6: IpAddr = IpAddr::V6(Ipv6Addr::LOCALHOST);

fn on(binds: &[String]) -> Vec<ListenerConfig> {
    binds
        .iter()
        .map(|bind| ListenerConfig {
            name: bind.clone(),
            bind: bind.clone(),
            mode: ListenerMode::Plain,
            role: ListenerRole::Inbound,
        })
        .collect()
}

/// Listen on `hosts`, all on one free port.
fn open(hosts: &[&str]) -> (Vec<TcpListener>, u16) {
    let mut last = String::new();
    // Another test may take the port between finding it and using it.
    for _ in 0..20 {
        let port = std::net::TcpListener::bind("[::]:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let binds: Vec<String> = hosts.iter().map(|host| format!("{host}:{port}")).collect();
        match listen(&on(&binds)) {
            Ok(sockets) => return (sockets, port),
            Err(err) => last = err,
        }
    }
    panic!("{hosts:?}: {last}");
}

/// The address `listener` sees when `from` connects. `None` when the
/// connection went to somebody else.
async fn seen(listener: &TcpListener, from: IpAddr, port: u16) -> Option<IpAddr> {
    let client = TcpStream::connect(SocketAddr::new(from, port)).await.ok()?;
    let accept = tokio::time::timeout(std::time::Duration::from_secs(5), listener.accept());
    let (_, peer) = accept.await.ok()?.unwrap();
    (peer.port() == client.local_addr().unwrap().port()).then_some(peer.ip())
}

/// Who `v4` and `v6` of the listeners on `hosts` see. macOS lets another
/// program listen on 127.0.0.1 and a port that is taken on every address, and
/// gives it the connection, so this tries a few ports.
async fn both_seen(hosts: &[&str], v4: usize, v6: usize) -> (Option<IpAddr>, Option<IpAddr>) {
    let mut found = (None, None);
    for _ in 0..4 {
        let (sockets, port) = open(hosts);
        found = (
            seen(&sockets[v4], V4, port).await,
            seen(&sockets[v6], V6, port).await,
        );
        if found.0.is_some() && found.1.is_some() {
            break;
        }
    }
    found
}

#[tokio::test]
async fn one_listener_on_the_ipv6_wildcard_takes_ipv4_too() {
    let (v4, v6) = both_seen(&["[::]"], 0, 0).await;
    assert_eq!(v4.map(|ip| ip.to_canonical()), Some(V4));
    assert_eq!(v6, Some(V6));
}

#[tokio::test]
async fn both_wildcards_share_a_port_in_either_order() {
    for hosts in [["0.0.0.0", "[::]"], ["[::]", "0.0.0.0"]] {
        let v4 = usize::from(hosts[1] == "0.0.0.0");
        let found = both_seen(&hosts, v4, 1 - v4).await;
        assert_eq!(found, (Some(V4), Some(V6)), "{hosts:?}");
    }
}

#[tokio::test]
async fn an_address_in_use_is_named() {
    let (_sockets, port) = open(&["127.0.0.1"]);
    let bind = format!("127.0.0.1:{port}");
    let err = listen(&on(std::slice::from_ref(&bind))).unwrap_err();
    assert!(err.starts_with(&bind), "{err}");
}
