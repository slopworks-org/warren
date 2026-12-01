//! Exercise registration over the same plain HTTP listener used by Android.

#![allow(clippy::unwrap_used, reason = "test fixtures and wire responses must satisfy the protocol")]

use axum::body::{Body, to_bytes};
use http::{Request, StatusCode, header::CACHE_CONTROL};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use std::{net::SocketAddr, path::PathBuf, sync::Arc, time::Duration};
use tokio::{io::AsyncWriteExt, net::TcpStream};
use warren_proto::register::{RegToken, sign_request, sign_resumable_request, verify_reply};
use warren_proto::{AgentConfig, Kv, REGISTER_PATH, codec};
use warren_server::{
    config::{Config, TlsMode},
    db::{Db, RegTokenRow},
    state::AppState,
    tls::CertStore,
    util::now,
    wg::Backend,
};

const RESUMABLE: &str = "/agent/v1/register-resumable";
const NONCE: &str = "00112233445566778899aabbccddeeff";

async fn request(addr: SocketAddr, path: &str, body: &str) -> (StatusCode, String) {
    let client = Client::builder(TokioExecutor::new()).build_http();
    let request = Request::post(format!("http://{addr}{path}")).body(Body::from(body.to_owned())).unwrap();
    let response = client.request(request).await.unwrap();
    if path == RESUMABLE && response.status() == StatusCode::OK {
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    }
    let status = response.status();
    let bytes = to_bytes(Body::new(response.into_body()), 8192).await.unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

fn signed(token: &RegToken, key: u8, resumable: bool) -> String {
    signed_key(token, &codec::encode_key(&[key; 32]), resumable)
}

fn signed_key(token: &RegToken, key: &str, resumable: bool) -> String {
    let mut kv = Kv::new();
    kv.push("token_id", token.id_hex());
    kv.push("pubkey", key);
    kv.push("nonce", NONCE);
    kv.push("os", "android");
    kv.push("e2ee", "1");
    if resumable {
        kv.push("resume", "1");
        sign_resumable_request(&token.secret, &mut kv);
    } else {
        sign_request(&token.secret, &mut kv);
    }
    kv.encode()
}

async fn listener(tokens: &[&RegToken]) -> (Arc<AppState>, SocketAddr, tokio::task::JoinHandle<()>) {
    let config = Config::from_toml("domain = 'warren.test'\n[tls]\nmode = 'self-signed'").unwrap();
    let db = Db::memory().unwrap();
    let user = db.create_user("alice", "unused", "user").unwrap();
    for token in tokens {
        db.create_reg_token(&RegTokenRow {
            id: token.id_hex(),
            user_id: user.id,
            secret: token.secret.to_vec(),
            name: "Lab phone".into(),
            group_ids: None,
            expires_at: now() + 600,
            used_at: None,
        })
        .unwrap();
    }
    let certs = Arc::new(CertStore::new(TlsMode::SelfSigned, PathBuf::new(), config.admin_host(), None, None).unwrap());
    let state = Arc::new(AppState::new(config, db, &[2; 32], [3; 32], certs, Backend::None));
    state.rebuild().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(warren_server::http::serve_http(Arc::clone(&state), listener));
    (state, addr, server)
}

#[tokio::test]
async fn invalid_keys_leave_both_registration_modes_and_the_token_unused() {
    let token = RegToken { id: [1; 6], secret: [2; 18] };
    let (state, addr, server) = listener(&[&token]).await;
    let mut one = [0; 32];
    one[0] = 1;
    for key in [&state.server_public_key, &codec::encode_key(&[0; 32]), &codec::encode_key(&one)] {
        for (path, resumable) in [(REGISTER_PATH, false), (RESUMABLE, true)] {
            assert_eq!(request(addr, path, &signed_key(&token, key, resumable)).await.0, StatusCode::BAD_REQUEST);
        }
    }
    assert!(state.db.devices().unwrap().is_empty());
    assert!(state.db.reg_token(&token.id_hex()).unwrap().unwrap().used_at.is_none());
    assert_eq!(request(addr, RESUMABLE, &signed(&token, 42, true)).await.0, StatusCode::OK);
    server.abort();
}

#[tokio::test]
async fn lost_receipt_can_only_be_recovered_for_the_original_enrollment() {
    let token = RegToken { id: [1; 6], secret: [2; 18] };
    let legacy = RegToken { id: [3; 6], secret: [4; 18] };
    let (state, addr, server) = listener(&[&token, &legacy]).await;

    let enrollment = signed(&token, 42, true);
    let stripped = Kv::parse(&enrollment.replace("e2ee=1\n", "")).unwrap();
    assert!(!warren_proto::register::verify_resumable_request(&token.secret, &stripped));
    assert_eq!(request(addr, REGISTER_PATH, &enrollment).await.0, StatusCode::FORBIDDEN);
    let mut abandoned = TcpStream::connect(addr).await.unwrap();
    abandoned
        .write_all(
            format!(
                "POST {RESUMABLE} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n\r\n{enrollment}",
                enrollment.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while state.db.devices().unwrap().is_empty() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap();
    drop(abandoned); // The client never reads the committed response.

    let device = state.db.devices().unwrap().pop().unwrap();
    assert!(device.e2ee);
    state.db.update_device(device.id, Some("Renamed"), None).unwrap();
    assert_eq!(request(addr, RESUMABLE, &signed(&token, 43, true)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(request(addr, RESUMABLE, enrollment.split("mac=").next().unwrap()).await.0, StatusCode::FORBIDDEN);
    let (status, receipt) = request(addr, RESUMABLE, &enrollment).await;
    assert_eq!(status, StatusCode::OK);
    let reply = Kv::parse(&receipt).unwrap();
    assert!(verify_reply(&token.secret, NONCE, &reply));
    assert_eq!(reply.get("e2ee"), Some("1"));
    assert!(reply.get("relay_secret").is_none());
    assert!(!verify_reply(&token.secret, NONCE, &Kv::parse(&receipt.replace("e2ee=1\n", "")).unwrap()));
    let config = AgentConfig::from_kv(&reply).unwrap();
    assert_eq!(config.name, "Lab phone");
    assert_eq!(i64::try_from(config.device_id).unwrap(), device.id);
    assert_eq!(state.db.devices().unwrap().len(), 1);
    assert_eq!(state.db.reg_token(&token.id_hex()).unwrap().unwrap().secret, Vec::<u8>::new());

    let once = signed(&legacy, 44, false);
    let (status, body) = request(addr, REGISTER_PATH, &once).await;
    assert_eq!(status, StatusCode::OK);
    let second = Kv::parse(&body).unwrap();
    assert!(verify_reply(&legacy.secret, NONCE, &second));
    assert_eq!(second.get("e2ee"), Some("1"));
    assert!(second.get("relay_secret").is_none());
    let snapshot = state.snapshot();
    let peer = snapshot.devices.get(&second.parse_field("device_id").unwrap()).unwrap();
    assert!(peer.e2ee);
    // Neither client has polled. Both directions already require peer encryption.
    assert!(snapshot.acl.e2ee.contains(&(peer.address, device.address)));
    assert!(snapshot.acl.e2ee.contains(&(device.address, peer.address)));
    assert_eq!(request(addr, REGISTER_PATH, &once).await.0, StatusCode::FORBIDDEN);

    state.db.update_device(device.id, None, Some(false)).unwrap();
    assert_eq!(request(addr, RESUMABLE, &enrollment).await.0, StatusCode::FORBIDDEN);
    state.db.update_device(device.id, None, Some(true)).unwrap();
    assert_eq!(request(addr, RESUMABLE, &enrollment).await, (StatusCode::OK, receipt));
    state.db.delete_device(device.id).unwrap();
    assert_eq!(request(addr, RESUMABLE, &enrollment).await.0, StatusCode::FORBIDDEN);

    server.abort();
}
