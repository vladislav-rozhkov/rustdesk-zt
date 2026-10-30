# Rendezvous / relay transport: facts for mTLS design

Sources: client repo (hbb_common submodule at fae47e0), upstream rustdesk-server 873230e (its own hbb_common pin 69cea8d was not checked out, so server-side hbb_common behaviour is inferred from the client-side copy). Refs are file:line.

## 1. Client <-> hbbs/hbbr channels

Ports (libs/hbb_common/src/config.rs:119-122): 21116 rendezvous, 21117 relay, 21118 WS rendezvous, 21119 WS relay. NAT-test/online port is 21115 (21116 - 1).
Server binds (rendezvous_server.rs:139,177-179): UDP 21116, TCP 21116, TCP 21115, TCP 21118, plus loopback console on 21115. hbbr (relay_server.rs:85-95): TCP 21117, WS 21119, loopback console.

| Channel | Message | Client sender | Server handler |
|---|---|---|---|
| UDP 21116 (default registration) | RegisterPeer (id, serial); RegisterPk (id, uuid, pk) when server sets request_pk | src/rendezvous_mediator.rs:367 start_udp, :1291 register_peer, :1244 register_pk | rendezvous_server.rs:374, :390 |
| TCP 21116 | PunchHoleRequest (controller to hbbs) | src/client.rs:953 (_start_inner; socket from connect_tcp at :824) | rendezvous_server.rs:533 handle_tcp, :722 handle_punch_hole_request |
| TCP 21116 | RequestRelay (controller, relay path) | src/client.rs:1804-1823 | rendezvous_server.rs:541 (forwards to target's UDP addr) |
| TCP 21116 | RelayResponse, PunchHoleSent, LocalAddr (controlled side, fresh short-lived TCP socket each) | rendezvous_mediator.rs:709-745, :1158-1180, :831 | rendezvous_server.rs:555,575,578 |
| TCP 21115 | TestNatRequest; OnlineRequest | src/common.rs:738 test_nat_type_; src/client.rs:5341 create_online_stream | rendezvous_server.rs:1134 handle_listener2 |
| UDP 21116 | UDP NAT probe (test_udp_uat), result goes in PunchHoleRequest.udp_port | client.rs:501-506, :5445 | not traced |
| TCP 21118/21119 | same protobuf as WS binary frames | hbb_common/src/websocket.rs:470 check_ws maps 21116/21115 to 21118 and 21117 to 21119 | rendezvous_server.rs:1184-1240; relay_server.rs:420-455 |
| TCP 21117 | RequestRelay{uuid, licence_key} from both legs, then raw byte pipe | controller client.rs:1853; controlled src/server.rs:398-425 | relay_server.rs:461 make_pair_ |
| health check | TCP to hbbs | client.rs:5255-5264 hc_connection_ | not in OSS server |

OSS hbbs accepts registration only on UDP: handle_tcp (rendezvous_server.rs:533-600) has no RegisterPeer arm and answers RegisterPk with NOT_SUPPORT (:596). The UI text says "server OSS doesn't include this feature" for TCP-only (src/lang/en.rs:252-253).

### Mode-forcing options

- disable-udp (libs/base/src/config/keys.rs:103; src/common.rs:2727 is_udp_disabled): RendezvousMediator::start (rendezvous_mediator.rs:647-659) uses start_tcp when is_udp_disabled() || use_ws() || Config::is_proxy(). start_tcp (:589) keeps one long-lived TCP 21116 connection (empty-frame heartbeat :617-621), runs secure_tcp key exchange, registers over it. Hole punching itself is unchanged (handle_punch_hole :1042-1180). Needs a server that accepts RegisterPeer over TCP (not OSS).
- allow-websocket (config.rs:2969; use_ws() :2938; "allow-*" options are true only when value == "Y", :2925-2933): check_ws rewrites every connect_tcp target to ws. Effects:
  - controller: force_relay = policy_relay || use_ws() (client.rs:2984); PunchHoleRequest.force_relay true; nat_type sent as SYMMETRIC (:853).
  - controlled: relay = use_ws() || is_proxy() || ph.force_relay (rendezvous_mediator.rs:1051-1052), so relay_v4 is true and it goes straight to create_relay; no TCP/UDP punch, no v6 punch (punch_v6 requires !relay, :1090); handle_intranet relays too (:763).
  - controller skips UDP NAT test and v6 socket when is_force_relay() (client.rs:492,500,518); test_nat_type treats use_ws() as non-direct (common.rs:707).
  - lost: all direct P2P (TCP punch, UDP/KCP, IPv6, LAN FetchLocalAddr; server also sets same_intranet = !ws && ..., rendezvous_server.rs:778). WebRTC may still form a direct pair under ws (client.rs:1170; rendezvous_mediator.rs:1058-1062), fork-specific.
  - stream key exchange with hbbs skipped: secure_tcp_impl returns early when use_ws() (common.rs:2283).
- Config::is_proxy() (socks/http proxy): same force-relay (client.rs:2983) and TCP-only registration.
- force-always-relay (config.rs:2930): controller force_relay, no WS needed.
- websocket-port (config.rs:2970; websocket.rs:540-575): alternate port for a reverse proxy serving /ws/id and /ws/relay.
- enable-udp-punch / enable-ipv6-punch (common.rs:1320-1332): per-transport punch toggles.
- direct-server / direct-access-port (rendezvous_mediator.rs:1333-1380): controlled side listens on TCP (default 21118) for IP-direct, no server involved.
- disable-tcp-listen (config.rs:2898): with udp_port <= 0 makes relay_v4 true (rendezvous_mediator.rs:1079).

## 2. TLS support already present

Only optional server-auth for WebSocket and for HTTPS proxies. Nothing for raw TCP/UDP rendezvous or relay, and no client certificates anywhere.

- Scheme: check_ws (websocket.rs:470-535) yields ws://ip:21118|21119 for IP endpoints. For domains it yields ws(s)://domain[:wsport]/ws/id or /ws/relay, and is wss only if the api-server option starts with https (websocket.rs:519-529). IP endpoints are always plain ws. tls.rs:18 is_plain = ws:// or http://. Test expectations at websocket.rs:635-676.
- Connector (websocket.rs:121-260): tokio-tungstenite with rustls first, then retry accepting invalid certs if allow-insecure-tls-fallback is set, then native-tls fallback; per-host cache in tls.rs.
- Verifier: hbb_common/src/verifier.rs client_config_safe :211 (webpki roots / platform verifier) and client_config_danger :251 (NoVerifier). All four builders end in with_no_client_auth() (:227,237,246,255).
- No pinned root, custom CA, or client identity: grep for with_client_auth_cert, add_root_certificate, Identity::from, custom_ca in src, libs/hbb_common/src, libs/base/src found nothing. Deps already present: tokio-rustls 0.26, tokio-native-tls, rustls-platform-verifier, rustls-native-certs, webpki-roots (hbb_common/Cargo.toml:54-68). tokio-rustls is also used by proxy.rs:10 and tests (websocket/proxy_tests.rs, tests/proxy_transport.rs use TlsAcceptor).
- Server: OSS hbbs/hbbr have no TLS. They use tokio-tungstenite 0.17 accept_hdr_async on plain TCP (rendezvous_server.rs:1218; relay_server.rs:453) and expect a reverse proxy for wss (comments at rendezvous_server.rs:1192-1207 warn about trusting X-Real-IP).
- Existing non-X.509 auth: hbbs has an Ed25519 key; clients hold the public half as option "key". key_exchange (src/common.rs:2292) verifies a KeyExchange signed by it and derives a NaCl secretbox stream key (hbb_common tcp.rs Encrypt, set_key). OSS server has no KeyExchange handler (grep of src/), so this works only against a newer/Pro server. Peer identity: hbbs signs IdPk{id,pk} with the same key (get_pk, rendezvous_server.rs:1245) and returns it in PunchHoleResponse/RelayResponse; controller verifies it in secure_connection (client.rs:1653, decode_id_pk) before the E2E handshake.
- Shared secret: licence_key in PunchHoleRequest and RequestRelay must equal the server -k key (rendezvous_server.rs:729; relay_server.rs:466). It is the only client check done today, and not for UDP RegisterPeer/RegisterPk.

## 3. rustdesk-server internals

- Identification: id string + uuid bytes + pk bytes per Peer (src/peer.rs:39-44, sqlite). RegisterPeer (UDP, rendezvous_server.rs:374) is unauthenticated: id length check, then update_addr stores the source addr (:612). RegisterPk (:390): id length 6..MAX, check_ip_blocker, first uuid wins, mismatching uuid gets UUID_MISMATCH, pk replaced only for same uuid. Identity is "first registrant of the uuid", not a credential.
- Punch hole: controller opens TCP/WS to hbbs, sends PunchHoleRequest. handle_tcp parks the controller's sink in tcp_punch keyed by source addr (:536). handle_punch_hole_request (:722) looks up target in PeerMap, checks last_reg_time, chooses relay / punch / FetchLocalAddr, and sends PunchHole to the target's registered UDP address via self.tx (:889-897). Target replies PunchHoleSent / LocalAddr / RelayResponse on a new TCP socket (:555-580) or UDP (:479); hbbs adds signed pk and forwards to the stored controller sink (send_to_tcp :854). Nothing authenticates the controller; the controlled side receives all instructions only on its UDP registration channel (source-address based).
- Relay request: controller sends RequestRelay{id, uuid (client-generated v4), relay_server} to hbbs; hbbs only forwards it to the target's UDP addr (:541-553). Both peers then connect to hbbr with RequestRelay{uuid, licence_key} (server.rs:410-421; client.rs:1871).
- hbbr pairing (relay_server.rs:461-497): knows only the uuid string and licence_key. First arrival is parked in PEERS keyed by uuid for 30 s; second arrival with the same uuid is paired and bytes are copied. Peer ids and certs are not used (RequestRelay.id is ignored). hbbs and hbbr are separate processes with no shared state, so hbbr cannot know which two peers hbbs authorised for a uuid without a new hbbs-to-hbbr channel.
- Cert-check hook points: (a) TLS accept before handle_listener_inner (rendezvous_server.rs:1174-1240) and handle_connection (relay_server.rs:386-420) for TCP/WS listeners 21116, 21115, 21118, 21117, 21119; (b) UDP RegisterPeer/RegisterPk (:374,:390) cannot carry TLS (would need DTLS or moving registration to TCP); (c) handle_punch_hole_request (:722) for requester policy; (d) update_addr (:612) / PeerMap::update_pk (peer.rs:96) to bind id to cert fingerprint instead of uuid/pk; (e) make_pair_ (relay_server.rs:461) to compare the two sockets' certs.

## 4. Proto location and socket abstraction

- rendezvous.proto exists only in the submodule: libs/hbb_common/protos/rendezvous.proto (built by hbb_common/build.rs:9). In this fork it also holds IdPk, KeyExchange/KxParams, WebRTC and HttpProxy messages. Any message change touches the submodule (and hbbs/hbbr must take the same bump). message.proto (peer to peer) is in libs/base/protos/message.proto, client-only.
- mTLS as a pure transport wrapper works without proto changes for all TCP-based channels; framing is length-prefixed BytesCodec over any AsyncRead+AsyncWrite:
  - tcp::DynTcpStream(Box<dyn TcpStreamTrait + Send + Sync>) (tcp.rs:25), FramedStream(Framed<DynTcpStream, BytesCodec>, SocketAddr, Option<Encrypt>, u64) (:65), FramedStream::from(impl TcpStreamTrait, addr) (:169). A tokio_rustls TlsStream can be boxed in here, as the HTTPS proxy path already does.
  - Stream enum (stream.rs:9-14): WebRTC (feature), WebSocket(WsFramedStream), Tcp(FramedStream); a TLS stream fits inside Stream::Tcp with no new variant.
  - Outbound chokepoint: socket_client::connect_tcp / connect_tcp_local (socket_client.rs:127,150) then FramedStream::new/connect (tcp.rs:119,148). Caveat: peer-to-peer TCP punch and direct connects also use connect_tcp_local (client.rs:1468; rendezvous_mediator.rs:1173,1560) and must stay plain.
  - Inbound on server: Framed<TcpStream, BytesCodec> (rendezvous_server.rs:1239; relay_server.rs StreamTrait impls :627-683); a TlsAcceptor in front is the hook.
  - WS path already takes Connector::Rustls(Arc<ClientConfig>) (websocket.rs:121-250); client identity = ClientConfig with with_client_auth_cert plus pinned roots in verifier.rs.
- Not coverable by a wrapper: UDP 21116 registration and the server-to-assistee push of PunchHole/RequestRelay. Options: DTLS (absent), force registration over TCP (existing disable-udp start_tcp path, which OSS hbbs lacks), or per-message signatures (proto change, submodule). The NaCl secure_tcp key exchange becomes redundant under TLS (already skipped when use_ws()). Port 21115 (NAT test, OnlineRequest) and hc use plain connect_tcp and need TLS too or removal.

## 5. Direct paths vs server

hbbr is bypassed whenever a direct connection succeeds; hbbs is bypassed only for IP-direct.
- TCP punch: controller PunchHoleRequest to hbbs, hbbs UDP PunchHole to target, target punches and replies PunchHoleSent over TCP, hbbs forwards PunchHoleResponse (peer addr + signed pk); controller then connect_tcp_local(peer, local_addr) (client.rs:1468), target punch_tcp_until_connected (rendezvous_mediator.rs:1181-1200, :1560). Afterwards no hbbs/hbbr traffic.
- UDP punch (KCP): same brokering with udp_port > 0 (client.rs:960; rendezvous_mediator.rs:1135-1139); data peer-to-peer over UDP (client.rs:5545).
- IPv6: socket_addr_v6 bytes relayed by hbbs in PunchHoleRequest/Sent; data direct (rendezvous_mediator.rs:1425 start_ipv6). Skipped when relaying.
- LAN same-intranet: hbbs sends FetchLocalAddr (rendezvous_server.rs:778-797); target answers LocalAddr over TCP 21116 (rendezvous_mediator.rs:831); controller connects to the local addr. hbbs still brokers and signs pk.
- IP or domain:port direct (client.rs:437-460) and direct-server (listens 21118 by default): no hbbs/hbbr at all. No signed_id_pk exists, so secure_connection (client.rs:1653) has no trusted identity and falls back to non-secure. Any cert check there must be peer-to-peer.
- WebRTC (fork): offer/answer/ICE ride hbbs messages; media direct if ICE nominates a non-TURN pair.
- Relay (SYMMETRIC NAT, force_relay, ws, proxy, punch-failure fallback client.rs:1550-1610): hbbs brokers, all data through hbbr 21117/21119.
- Always via hbbs regardless of path: RegisterPeer/RegisterPk heartbeats, NAT test, online queries, hc, and the signed IdPk the controller uses to authenticate the assistee.
- Current peer-to-peer trust: E2E NaCl handshake keyed by the hbbs-signed pk (secure_connection), not by any X.509 CA.

## Uncertainties

- Server hbb_common (pin 69cea8d) not checked out; absence of KeyExchange, WebRTC, HttpProxy and TCP RegisterPeer in OSS hbbs/hbbr is from grepping server src/ only. Pro server behaviour unknown.
- UDP NAT-test server handler not traced.
- Not checked whether this fork's own server differs from upstream OSS.
- Controlled-side authorization (src/server/connection.rs) and hbbs_http not read.
