use chat_p2p::transfer::compute_file_sha256;
use chat_p2p::{P2pEngine, P2pEvent};
use chat_protocol::{ClientPacket, NatType, P2pPurpose, SecureTcpConnection, ServerPacket};
use std::time::Duration;

async fn tcp_connect(endpoint: &str) -> SecureTcpConnection {
    SecureTcpConnection::connect_client(endpoint)
        .await
        .expect("connect encrypted TCP server")
}

async fn send_pkt(conn: &mut SecureTcpConnection, pkt: ClientPacket) {
    conn.writer.send_packet(&pkt).await.unwrap();
}

async fn recv_matching<F>(conn: &mut SecureTcpConnection, mut pred: F) -> ServerPacket
where
    F: FnMut(&ServerPacket) -> bool,
{
    tokio::time::timeout(Duration::from_secs(5), async {
        while let Some(pkt) = conn.reader.recv_packet::<ServerPacket>().await.unwrap() {
            if pred(&pkt) {
                return pkt;
            }
        }
        panic!("encrypted TCP connection closed before matching packet arrived");
    })
    .await
    .expect("timed out waiting for expected server packet")
}

#[tokio::test]
async fn end_to_end_wechat_business_and_p2p_file_transfer() {
    let tmp = std::env::temp_dir().join(format!("chat_e2e_{}", uuid::Uuid::new_v4()));
    tokio::fs::create_dir_all(&tmp).await.unwrap();
    let db_path = tmp.join("server.db");

    let server = chat_server::start_server(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        &db_path,
    )
    .await
    .expect("start server");

    let tcp_target = format!("{}#{}", server.tcp_addr, server.server_fingerprint_sha256);
    let stun_addr = server.stun_addr;

    // 1. Register Alice & Bob over encrypted binary TCP (with server Ed25519 fingerprint pin).
    let mut ws_a = tcp_connect(&tcp_target).await;
    let mut ws_b = tcp_connect(&tcp_target).await;

    send_pkt(
        &mut ws_a,
        ClientPacket::Register {
            username: "alice".into(),
            nickname: "小爱".into(),
            password: "password123".into(),
            invite_code: String::new(),
        },
    )
    .await;
    let alice_id = match recv_matching(&mut ws_a, |p| matches!(p, ServerPacket::AuthOk { .. })).await {
        ServerPacket::AuthOk {
            user, stun_port, ..
        } => {
            assert_eq!(stun_port, stun_addr.port());
            user.id
        }
        _ => unreachable!(),
    };

    send_pkt(
        &mut ws_b,
        ClientPacket::Register {
            username: "bob".into(),
            nickname: "阿博".into(),
            password: "password123".into(),
            invite_code: String::new(),
        },
    )
    .await;
    let bob_id = match recv_matching(&mut ws_b, |p| matches!(p, ServerPacket::AuthOk { .. })).await {
        ServerPacket::AuthOk { user, .. } => user.id,
        _ => unreachable!(),
    };

    // 2. WeChat friend search -> friend request -> accept.
    send_pkt(
        &mut ws_a,
        ClientPacket::SearchUsers {
            query: "bob".into(),
        },
    )
    .await;
    let found = recv_matching(&mut ws_a, |p| matches!(p, ServerPacket::SearchResults { .. })).await;
    if let ServerPacket::SearchResults { users, .. } = found {
        assert_eq!(users.len(), 1);
        assert_eq!(users[0].id, bob_id);
    }

    send_pkt(
        &mut ws_a,
        ClientPacket::SendFriendRequest {
            to_user_id: bob_id.clone(),
            greeting: "你好，我是小爱".into(),
        },
    )
    .await;
    let req_id = match recv_matching(&mut ws_b, |p| matches!(p, ServerPacket::FriendRequestCreated { .. })).await {
        ServerPacket::FriendRequestCreated { request } => {
            assert_eq!(request.from_user.id, alice_id);
            request.id
        }
        _ => unreachable!(),
    };

    send_pkt(
        &mut ws_b,
        ClientPacket::RespondFriendRequest {
            request_id: req_id,
            accept: true,
        },
    )
    .await;
    recv_matching(&mut ws_a, |p| {
        matches!(p, ServerPacket::FriendRequestUpdated { new_friend: Some(_), .. })
    })
    .await;

    // 3. Regular text chat goes through server.
    send_pkt(
        &mut ws_a,
        ClientPacket::SendTextMessage {
            client_msg_id: "m1".into(),
            to_user_id: bob_id.clone(),
            content: "普通聊天信息走服务器！".into(),
        },
    )
    .await;
    let delivered = recv_matching(&mut ws_b, |p| {
        matches!(p, ServerPacket::MessageDelivered { message, .. } if message.content.contains("走服务器"))
    })
    .await;
    if let ServerPacket::MessageDelivered { message, .. } = delivered {
        assert_eq!(message.from_user_id, alice_id);
        assert_eq!(message.content, "普通聊天信息走服务器！");
    }

    // 4. Server-signaled STUN + simultaneous UDP hole punching + direct QUIC file transfer!
    let dir_a = tmp.join("dl_a");
    let dir_b = tmp.join("dl_b");
    tokio::fs::create_dir_all(&dir_a).await.unwrap();
    tokio::fs::create_dir_all(&dir_b).await.unwrap();

    let src_file = dir_a.join("video_clip.dat");
    let data: Vec<u8> = (0..(256 * 1024)).map(|i| ((i * 31) % 256) as u8).collect();
    tokio::fs::write(&src_file, &data).await.unwrap();
    let (file_size, file_sha256) = compute_file_sha256(&src_file).await.unwrap();

    let (p2p_a, mut ev_a) = P2pEngine::start("127.0.0.1:0".parse().unwrap(), Some(stun_addr), dir_a).unwrap();
    let (p2p_b, mut ev_b) = P2pEngine::start("127.0.0.1:0".parse().unwrap(), Some(stun_addr), dir_b).unwrap();

    let cand_a = p2p_a.discover_candidates().await;
    let session_id = uuid::Uuid::new_v4().to_string();
    let transfer_id = uuid::Uuid::new_v4().to_string();

    send_pkt(
        &mut ws_a,
        ClientPacket::P2pOffer {
            session_id: session_id.clone(),
            to_user_id: bob_id.clone(),
            purpose: P2pPurpose::FileTransfer {
                transfer_id: transfer_id.clone(),
                file_name: "video_clip.dat".into(),
                file_size,
                file_sha256: file_sha256.clone(),
            },
            candidates: cand_a,
            cert_sha256: p2p_a.cert_sha256().to_string(),
            nat_type: NatType::Cone,
        },
    )
    .await;

    // Bob receives signaling offer via server, discovers candidates via STUN, sends P2pAnswer, and starts punching!
    let offer_from_a = recv_matching(&mut ws_b, |p| matches!(p, ServerPacket::P2pIncomingOffer { .. })).await;
    let a_cands_seen = match offer_from_a {
        ServerPacket::P2pIncomingOffer { candidates, .. } => candidates,
        _ => unreachable!(),
    };
    let cand_b = p2p_b.discover_candidates().await;
    send_pkt(
        &mut ws_b,
        ClientPacket::P2pAnswer {
            session_id: session_id.clone(),
            to_user_id: alice_id.clone(),
            candidates: cand_b,
            cert_sha256: p2p_b.cert_sha256().to_string(),
            nat_type: NatType::Cone,
        },
    )
    .await;

    let b_punch_task = {
        let p2p_b = p2p_b.clone();
        let sid = session_id.clone();
        tokio::spawn(async move {
            p2p_b.punch_hole(&sid, &a_cands_seen, Duration::from_secs(3)).await
        })
    };

    // Alice receives Bob's P2pAnswer and starts punching + direct QUIC transfer!
    let (b_cands_seen, b_cert) = match recv_matching(&mut ws_a, |p| matches!(p, ServerPacket::P2pPeerAnswer { .. })).await {
        ServerPacket::P2pPeerAnswer {
            candidates,
            cert_sha256,
            ..
        } => (candidates, cert_sha256),
        _ => unreachable!(),
    };

    let a_transfer_task = {
        let p2p_a = p2p_a.clone();
        let sid = session_id.clone();
        let tid = transfer_id.clone();
        let aid = alice_id.clone();
        let bid = bob_id.clone();
        let path = src_file.clone();
        let sha = file_sha256.clone();
        tokio::spawn(async move {
            p2p_a
                .send_file_direct(
                    sid,
                    tid,
                    aid,
                    bid,
                    NatType::Cone,
                    NatType::Cone,
                    b_cands_seen,
                    b_cert,
                    path,
                    "video_clip.dat".into(),
                    file_size,
                    sha,
                    Duration::from_secs(3),
                )
                .await;
        })
    };

    let mut saved_file = None;
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(6), ev_b.recv()).await {
        match ev {
            P2pEvent::IncomingFileOffer { transfer_id: tid, .. } => {
                p2p_b.respond_incoming_file(&tid, true).await;
            }
            P2pEvent::TransferCompleted { saved_path, .. } => {
                saved_file = saved_path;
                break;
            }
            P2pEvent::TransferFailed { reason, .. } => panic!("B failed: {reason}"),
            _ => {}
        }
    }
    b_punch_task.await.unwrap().expect("B hole punch succeeded");
    a_transfer_task.await.unwrap();

    let saved = saved_file.expect("file saved");
    assert_eq!(tokio::fs::read(&saved).await.unwrap(), data);

    // 5. Simulate NAT block -> direct file transfer fails, regular server text chat STILL works!
    p2p_b.set_simulate_nat_block(true);
    let sid_fail = uuid::Uuid::new_v4().to_string();
    let tid_fail = uuid::Uuid::new_v4().to_string();
    let cand_b_blocked = p2p_b.discover_candidates().await;
    p2p_a
        .send_file_direct(
            sid_fail,
            tid_fail.clone(),
            alice_id.clone(),
            bob_id.clone(),
            NatType::Cone,
            NatType::Cone,
            cand_b_blocked,
            p2p_b.cert_sha256().to_string(),
            src_file,
            "video_clip.dat".into(),
            file_size,
            file_sha256,
            Duration::from_millis(500),
        )
        .await;

    let mut saw_fail = false;
    while let Ok(Some(ev)) = tokio::time::timeout(Duration::from_secs(2), ev_a.recv()).await {
        if let P2pEvent::TransferFailed { transfer_id: tid, .. } = ev {
            if tid == tid_fail {
                saw_fail = true;
                break;
            }
        }
    }
    assert!(saw_fail, "file transfer must fail when P2P direct link is blocked");

    // Regular text chat via server STILL succeeds while NAT is blocked!
    send_pkt(
        &mut ws_a,
        ClientPacket::SendTextMessage {
            client_msg_id: "m2".into(),
            to_user_id: bob_id.clone(),
            content: "虽然不能直连传文件，但普通文字照常发！".into(),
        },
    )
    .await;
    recv_matching(&mut ws_b, |p| {
        matches!(p, ServerPacket::MessageDelivered { message, .. } if message.content.contains("照常发"))
    })
    .await;

    server.shutdown();
    let _ = tokio::fs::remove_dir_all(&tmp).await;
}

#[tokio::test]
async fn registration_anti_abuse_invite_codes_disable_and_rate_limits() {
    let tmp = std::env::temp_dir().join(format!("chat_anti_abuse_{}", uuid::Uuid::new_v4()));
    tokio::fs::create_dir_all(&tmp).await.unwrap();

    // 1. `--disable-register` rejects all new account registrations cleanly.
    let db_disabled = tmp.join("disabled.db");
    let srv_disabled = chat_server::start_server_with_policy(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        &db_disabled,
        chat_server::RegisterPolicy {
            disable_register: true,
            ..Default::default()
        },
    )
    .await
    .unwrap();
    let mut c_dis = tcp_connect(&srv_disabled.tcp_addr.to_string()).await;
    send_pkt(
        &mut c_dis,
        ClientPacket::Register {
            username: "blocked_user".into(),
            nickname: "拒绝".into(),
            password: "password123".into(),
            invite_code: String::new(),
        },
    )
    .await;
    let err = recv_matching(&mut c_dis, |p| matches!(p, ServerPacket::AuthError { .. })).await;
    match err {
        ServerPacket::AuthError { message } => assert!(message.contains("关闭"), "got: {message}"),
        _ => unreachable!(),
    }
    srv_disabled.shutdown();

    // 2. Invite codes (both static & one-time DB codes) + single-conn repeat register guard + per-IP rate limit.
    let db_inv = tmp.join("invite.db");
    let one_time_code = {
        let db = chat_server::db::Database::open(&db_inv).unwrap();
        let codes = db.generate_invite_codes(1).unwrap();
        assert_eq!(codes.len(), 1);
        codes.into_iter().next().unwrap()
    };

    let srv = chat_server::start_server_with_policy(
        "127.0.0.1:0".parse().unwrap(),
        "127.0.0.1:0".parse().unwrap(),
        &db_inv,
        chat_server::RegisterPolicy {
            disable_register: false,
            static_invite_code: Some("SECRET-TEAM".to_string()),
            require_invite_code: true,
            reg_limit_per_hour: 2,
            reg_limit_per_day: 5,
            max_users: None,
        },
    )
    .await
    .unwrap();
    let target = srv.tcp_addr.to_string();

    // 2a. Missing / wrong invite code MUST be rejected.
    let mut c1 = tcp_connect(&target).await;
    send_pkt(
        &mut c1,
        ClientPacket::Register {
            username: "bad_inv".into(),
            nickname: "无码".into(),
            password: "password123".into(),
            invite_code: "WRONG-CODE".into(),
        },
    )
    .await;
    let err = recv_matching(&mut c1, |p| matches!(p, ServerPacket::AuthError { .. })).await;
    match err {
        ServerPacket::AuthError { message } => assert!(message.contains("邀请码"), "got: {message}"),
        _ => unreachable!(),
    }

    // 2b. Valid one-time DB invite code succeeds!
    send_pkt(
        &mut c1,
        ClientPacket::Register {
            username: "user_one".into(),
            nickname: "一号".into(),
            password: "password123".into(),
            invite_code: one_time_code.clone(),
        },
    )
    .await;
    recv_matching(&mut c1, |p| matches!(p, ServerPacket::AuthOk { .. })).await;

    // 2c. Single-connection repeat Register guard MUST reject second Register on same TCP connection!
    send_pkt(
        &mut c1,
        ClientPacket::Register {
            username: "repeat_on_same_conn".into(),
            nickname: "重复".into(),
            password: "password123".into(),
            invite_code: "SECRET-TEAM".into(),
        },
    )
    .await;
    let err = recv_matching(&mut c1, |p| matches!(p, ServerPacket::AuthError { .. })).await;
    match err {
        ServerPacket::AuthError { message } => assert!(message.contains("禁止重复注册"), "got: {message}"),
        _ => unreachable!(),
    }

    // 2d. Reusing the already-consumed one-time invite code on a fresh connection MUST fail!
    let mut c2 = tcp_connect(&target).await;
    send_pkt(
        &mut c2,
        ClientPacket::Register {
            username: "user_reuse".into(),
            nickname: "复用".into(),
            password: "password123".into(),
            invite_code: one_time_code,
        },
    )
    .await;
    let err = recv_matching(&mut c2, |p| matches!(p, ServerPacket::AuthError { .. })).await;
    match err {
        ServerPacket::AuthError { message } => assert!(message.contains("邀请码"), "got: {message}"),
        _ => unreachable!(),
    }

    // 2e. Static invite code succeeds as the 2nd registration from 127.0.0.1!
    send_pkt(
        &mut c2,
        ClientPacket::Register {
            username: "user_two".into(),
            nickname: "二号".into(),
            password: "password123".into(),
            invite_code: "SECRET-TEAM".into(),
        },
    )
    .await;
    recv_matching(&mut c2, |p| matches!(p, ServerPacket::AuthOk { .. })).await;

    // 2f. 3rd registration from same IP within 1 hour MUST hit IP rate limit (`reg_limit_per_hour = 2`)!
    let mut c3 = tcp_connect(&target).await;
    send_pkt(
        &mut c3,
        ClientPacket::Register {
            username: "user_three".into(),
            nickname: "三号".into(),
            password: "password123".into(),
            invite_code: "SECRET-TEAM".into(),
        },
    )
    .await;
    let err = recv_matching(&mut c3, |p| matches!(p, ServerPacket::AuthError { .. })).await;
    match err {
        ServerPacket::AuthError { message } => assert!(message.contains("频繁"), "got: {message}"),
        _ => unreachable!(),
    }

    srv.shutdown();
    let _ = tokio::fs::remove_dir_all(&tmp).await;
}
