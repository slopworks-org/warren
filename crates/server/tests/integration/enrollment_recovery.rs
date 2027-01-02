use super::common::*;
use axum::body::{Body, to_bytes};
use http::{Request, StatusCode, header::CACHE_CONTROL};
use hyper_util::{client::legacy::Client, rt::TokioExecutor};
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::{io::AsyncWriteExt, net::TcpStream};
use warren_proto::register::{RegToken, sign_request, verify_reply};
use warren_proto::{AgentConfig, Kv, REGISTER_PATH, codec};
use warren_server::db::RegTokenRow;
use warren_server::state::AppState;
use warren_server::util::now;

const NONCE: &str = "00112233445566778899aabbccddeeff";

async fn request(addr: SocketAddr, path: &str, body: &str) -> (StatusCode, String) {
    let client = Client::builder(TokioExecutor::new()).build_http();
    let response = client
        .request(Request::post(format!("http://{addr}{path}")).body(Body::from(body.to_owned())).unwrap())
        .await
        .unwrap();
    if path == REGISTER_PATH && response.status() == StatusCode::OK {
        assert_eq!(response.headers()[CACHE_CONTROL], "no-store");
    }
    let status = response.status();
    let bytes = to_bytes(Body::new(response.into_body()), 8192).await.unwrap();
    (status, String::from_utf8(bytes.to_vec()).unwrap())
}

fn signed(token: &RegToken, key: u8) -> String {
    signed_key(token, &codec::encode_key(&[key; 32]))
}

fn signed_key(token: &RegToken, key: &str) -> String {
    let mut kv = Kv::new();
    kv.push("token_id", token.id_hex());
    kv.push("pubkey", key);
    kv.push("nonce", NONCE);
    kv.push("os", "android");
    sign_request(&token.secret, &mut kv);
    kv.encode()
}

async fn listener(tokens: &[&RegToken]) -> (Arc<AppState>, SocketAddr, tokio::task::JoinHandle<()>) {
    let state = make_state("");
    let user = add_user(&state, "alice", "user", None);
    for token in tokens {
        state
            .db
            .create_reg_token(&RegTokenRow {
                id: token.id_hex(),
                user_id: user,
                secret: token.secret.to_vec(),
                name: "Lab phone".into(),
                group_ids: None,
                expires_at: now() + 600,
                used_at: None,
            })
            .unwrap();
    }
    state.rebuild().unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(warren_server::http::serve_http(Arc::clone(&state), listener));
    (state, addr, server)
}

#[tokio::test]
async fn invalid_keys_leave_registration_token_unused() {
    let token = RegToken { id: [1; 6], secret: [2; 18] };
    let (state, addr, server) = listener(&[&token]).await;
    let mut one = [0; 32];
    one[0] = 1;
    for key in [&state.server_public_key, &codec::encode_key(&[0; 32]), &codec::encode_key(&one)] {
        assert_eq!(request(addr, REGISTER_PATH, &signed_key(&token, key)).await.0, StatusCode::BAD_REQUEST);
    }
    assert!(state.db.devices().unwrap().is_empty());
    assert!(state.db.reg_token(&token.id_hex()).unwrap().unwrap().used_at.is_none());
    assert_eq!(request(addr, REGISTER_PATH, &signed(&token, 42)).await.0, StatusCode::OK);
    server.abort();
}

#[tokio::test]
async fn lost_receipt_can_only_be_recovered_for_the_original_enrollment() {
    let token = RegToken { id: [1; 6], secret: [2; 18] };
    let second_token = RegToken { id: [3; 6], secret: [4; 18] };
    let (state, addr, server) = listener(&[&token, &second_token]).await;

    let enrollment = signed(&token, 42);
    assert_eq!(request(addr, "/agent/v1/register-resumable", &enrollment).await.0, StatusCode::NOT_FOUND);
    let mut abandoned = TcpStream::connect(addr).await.unwrap();
    abandoned
        .write_all(
            format!(
                "POST {REGISTER_PATH} HTTP/1.1\r\nHost: {addr}\r\nContent-Length: {}\r\n\r\n{enrollment}",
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
    drop(abandoned);

    let device = state.db.devices().unwrap().pop().unwrap();
    edit_dev(&state, device.id, Some("Renamed"), None);
    assert_eq!(request(addr, REGISTER_PATH, &signed(&token, 43)).await.0, StatusCode::FORBIDDEN);
    assert_eq!(request(addr, REGISTER_PATH, enrollment.split("mac=").next().unwrap()).await.0, StatusCode::FORBIDDEN);
    let (status, receipt) = request(addr, REGISTER_PATH, &enrollment).await;
    assert_eq!(status, StatusCode::OK);
    let reply = Kv::parse(&receipt).unwrap();
    assert!(verify_reply(&token.secret, NONCE, &reply));
    assert_eq!(reply.get("relay_secret"), None);
    let config = AgentConfig::from_kv(&reply).unwrap();
    assert_eq!((config.name.as_str(), i64::try_from(config.device_id).unwrap()), ("Lab phone", device.id));
    assert_eq!(state.db.devices().unwrap().len(), 1);
    assert_eq!(state.db.reg_token(&token.id_hex()).unwrap().unwrap().secret, Vec::<u8>::new());

    let peer_req = signed(&second_token, 44);
    let (status, body) = request(addr, REGISTER_PATH, &peer_req).await;
    assert_eq!(status, StatusCode::OK);
    let second = Kv::parse(&body).unwrap();
    assert!(verify_reply(&second_token.secret, NONCE, &second));
    assert_eq!(second.get("relay_secret"), None);
    let snapshot = state.snapshot();
    let peer = snapshot.devices.get(&second.parse_field("device_id").unwrap()).unwrap();
    assert!(
        snapshot.acl.e2ee.contains(&(peer.address, device.address))
            && snapshot.acl.e2ee.contains(&(device.address, peer.address))
    );
    assert_eq!(request(addr, REGISTER_PATH, &peer_req).await, (StatusCode::OK, body));
    assert_eq!(request(addr, REGISTER_PATH, &signed(&second_token, 45)).await.0, StatusCode::FORBIDDEN);

    edit_dev(&state, device.id, None, Some(false));
    assert_eq!(request(addr, REGISTER_PATH, &enrollment).await.0, StatusCode::FORBIDDEN);
    edit_dev(&state, device.id, None, Some(true));
    assert_eq!(request(addr, REGISTER_PATH, &enrollment).await, (StatusCode::OK, receipt));
    state.db.delete_device(device.id).unwrap();
    assert_eq!(request(addr, REGISTER_PATH, &enrollment).await.0, StatusCode::FORBIDDEN);

    server.abort();
}
