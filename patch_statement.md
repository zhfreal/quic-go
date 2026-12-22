# Codebase Change Statement: quic-go

**Current Codebase:** `zhfreal/quic-go` (`main-patched`)  
**Original Upstream Baseline:** `quic-go/quic-go` (`v0.61.0`, Commit `579ee19d261db7a6ec46a5ef4ad4fa8d9e262c82`)  
**Repository Location:** `./quic-go-mine`  
**Supported Targets:** Windows (`386`, `amd64`, `arm64`), Linux (`386`, `amd64`, `arm` `GOARM=5,6,7`, `arm64`), macOS (`darwin/amd64`, `darwin/arm64`)

---

## Executive Summary

This document describes the complete architectural, functional, performance, and security delta between the current codebase (`./quic-go-mine`, module `github.com/apernet/quic-go`) and the original upstream baseline (`quic-go/quic-go @ v0.61.0`, commit `579ee19d261db7a6ec46a5ef4ad4fa8d9e262c82`).

The modifications against the original upstream baseline fall into two groups:
1. **New Features**: Google Chrome QUIC fingerprint parroting (`Config.ChromeParrot`, `ZeroLengthConnectionIDGenerator`), RFC 9368 version negotiation and GREASE transport parameter shuffling, post-quantum hybrid key exchange (`X25519MLKEM768`) in a dedicated QUIC ClientHello spec, Chrome-aligned chaos Initial packet splitting/padding and coalescing rules, pluggable congestion control interfaces (`congestion/interface.go`, `monotime/time.go`), `Transport.DisableGSO`, `Config.DisablePathManager`, custom datagram frame size tunables, `Conn.InitialPacketSize()`, `Conn.SetRemoteAddr()`, `Conn.Config()`, HTTP/3 `Server.ServeUnix` / `Conn` customization, and unified integration with `github.com/metacubex/utls` (via `github.com/zhfreal/utls v1.9.0-patch21`).
2. **Bugfixes**: uTLS `QUICErrorEvent` panic elimination, defensive nil-pointer guards in uTLS and `SendProbe`, `ConnectionState` metadata preservation (`CurveID`, `ECHAccepted`), strict validation for unsupported `tls.Config` fields under `ChromeParrot`, packet number length and chaos padding size verification, comprehensive `*packetBuffer` pool reclamation across `Transport`, `baseServer`, `sendQueue`, and `packetPacker`, backing-array pointer clearing across queues/maps/streams, timer reuse/cleanup, OOM `LimitReader` bounds, `sni.go` / `token_store.go` / `lost_packet_tracker.go` / `connection.go` bounds guards, 32-bit `quicvarint` test portability, and cached CRC32 table lookup.

---

## New Features

### Module Renaming & Build Tooling (`go.mod`, `module_rename.sh`, workspace imports)
* Renamed module path from `github.com/quic-go/quic-go` to `github.com/apernet/quic-go` across imports, internal packages, and `go.mod` (`go 1.25.0`), retaining `module_rename.sh`.

### Google Chrome QUIC Fingerprint Parroting (`chrome_parrot.go`, `config.go`, `interface.go`, `internal/protocol/connection_id.go`)
* **`Config.ChromeParrot`**:
  - Added `ChromeParrot` on `quic.Config`, automatically enabling DATAGRAM support (`OmitMaxDatagramFrameSize = false`) and pinning Chrome transport parameters (`chromeMaxIdleTimeout = 30s`, `chromeInitialMaxStreamData = 6 MiB`, `chromeInitialMaxData = 15 MiB`, `chromeMaxIncomingStreams = 100`, `chromeMaxIncomingUniStreams = 103`, `chromeInitialPacketSize = 1250`, `chromeMaxUDPPayloadSize = 1472`, `chromeMaxDatagramFrameSize = 65536`) while ensuring auto-tuning ceilings remain at least the starting windows.
* **Zero-Length & Fixed-Length Initial Connection IDs**:
  - Added `ZeroLengthConnectionIDGenerator` in `chrome_parrot.go` to emit 0-length client source connection IDs.
  - Added `protocol.GenerateChromeConnectionIDForInitial` in `internal/protocol/connection_id.go` and wired `Transport.doDial` to emit Chrome-sized initial destination connection IDs and start client Initial packet numbers at `1` when `ChromeParrot` is enabled.

### RFC 9368 QUIC Version Information & GREASE Transport Parameters (`internal/wire/transport_parameters.go`, `internal/wire/transport_parameters_chrome.go`)
* Added `ChromeFingerprint` to `wire.TransportParameters` and implemented `marshalChrome()` to:
  - Shuffle transport parameter emission order per connection (`shuffleParams`).
  - Send `version_information` (`0x11`, RFC 9368) with QUIC v1 and a randomized `0x?a?a?a?a` GREASE version in shuffled available-version order.
  - Send `google_connection_options` (`0x3128`) carrying `ORIG`.
  - Send a large-ID GREASE parameter (`31*N + 27`, 8-byte varint) with uniformly randomized value length (`0..15` bytes).
  - Omit `ack_delay_exponent`, `max_ack_delay`, `disable_active_migration`, and `active_connection_id_limit` (relying on protocol defaults).

### Chrome QUIC ClientHello Spec with Post-Quantum Hybrid Key Exchange (`internal/handshake/chrome_client_hello.go`, `internal/handshake/tls_conn.go`, `internal/handshake/tls_conn_utls.go`, `internal/handshake/crypto_setup.go`)
* Added `tlsQUICConn` interface and `utlsQUICConn` adapter integrating `github.com/metacubex/utls v1.9.0-patch21` (replaced with `github.com/zhfreal/utls v1.9.0-patch21`, adding indirect dependencies `github.com/andybalholm/brotli v1.0.6`, `github.com/cloudflare/circl v1.6.4`, `github.com/klauspost/compress v1.17.9`, and `golang.org/x/exp v0.0.0-20240904232852-e7e105dedf7e`).
* Added `chromeQUICClientHelloSpec(alpn)` using TLS 1.3 cipher suites, shuffled extensions (`utls.ShuffleChromeTLSExtensions`), `X25519MLKEM768` + `X25519` key shares, `utls.CertCompressionBrotli`, `utls.ApplicationSettingsExtensionNew`, and `utls.BoringGREASEECH()`.
* Disabled session resumption and 0-RTT when `ChromeParrot` is active (`allow0RTT = enable0RTT && !chromeParrot`, `SessionTicketsDisabled = true`) because `crypto/tls` and `uTLS` `SessionState` internals are not interchangeable.

### Chaos Initial Packet Shaping & Coalescing (`packet_packer.go`, `packet_packer_chaos.go`, `crypto_stream.go`, `internal/protocol/packet_number.go`, `internal/ackhandler/sent_packet_handler.go`)
* Implemented `chromeCryptoSplit`, `shredCryptoFrames`, `spreadPadding`, and `appendChaosProtectedPayload` in `packet_packer_chaos.go` along with `PendingLen`, `WriteOffset`, and `PopCryptoFrameTail` in `crypto_stream.go` to split large Initial ClientHellos (head + tail first, middle after) and randomly fragment CRYPTO frames, PING frames, and padding runs while preserving exact encoded packet length.
* Disabled quic-go's default ClientHello scrambling when `ChromeParrot` is enabled (`newInitialCryptoStream`), prevented coalescing across encryption levels (`noCoalescing`) and split Handshake ACKs from Handshake CRYPTO (`splitAckFromCrypto`) for `ChromeParrot` clients, and added `PacketNumberLengthForHeaderChrome` / `SetLastDatagramPadding` for Chrome-matching packet number length selection.

### Pluggable Congestion Control, Path/Datagram & HTTP/3 Extensions (`congestion/interface.go`, `monotime/time.go`, `internal/ackhandler/cc_adapter*.go`, `transport.go`, `connection.go`, `interface.go`, `http3/server.go`, `frame_sorter.go`, `internal/utils/tree/*`, `internal/utils/streamframe_interval.go`, `sys_conn.go`, `sys_conn_windows.go`, `sys_conn_windows_test.go`)
* Exported `congestion` (`CongestionControl`, `CongestionControlEx`, `RTTStatsProvider`) and `monotime` packages along with `internal/ackhandler/cc_adapter.go` / `cc_adapter_ex.go` and `Conn.SetCongestionControl` / `Conn.InitialPacketSize`.
* Added `Transport.DisableGSO` (plumbed through `sys_conn.go`, `sys_conn_windows.go`, and `sys_conn_windows_test.go`), `Config.DisablePathManager` (direct remote address update on authenticated 1-RTT packets via `Conn.conn.ChangeRemoteAddr`), `Config.OmitMaxDatagramFrameSize`, `Config.AssumePeerMaxDatagramFrameSize`, `Config.MaxDatagramFrameSize`, `Conn.SetRemoteAddr`, `Conn.Config`, `frame_sorter.go` tree-backed interval tracking (`internal/utils/tree`, `internal/utils/streamframe_interval.go`), and `http3/server.go` updates.

---

## Bugfixes

### uTLS Adapter Error Handling, Nil Safety, Metadata & Validation (`internal/handshake/tls_conn_utls.go`, `quic_event_go125.go`, `quic_event_go126.go`)
* **Elimination of `QUICErrorEvent` Panic**: Added `newQUICErrorEvent(err error)` across `quic_event_go126.go` (populating `tls.QUICEvent.Err`) and `quic_event_go125.go` (carrying `err.Error()` in `tls.QUICEvent.Data` and reconstructing the error in `extractQUICEventError`), and handled `case utls.QUICErrorEvent:` in `utlsQUICConn.NextEvent()` so handshake errors propagate cleanly on both Go 1.25 and Go 1.26+ instead of hitting the default panic branch or being silently dropped.
* **Nil & Lifecycle Safety**: Added `nil` checks in `utlsQUICConn.Close()` (`if c == nil`, `if c.conn == nil`), cleared `c.spec = nil` on `Close()` and `QUICHandshakeDone`, guarded `if c.spec == nil` in `SetTransportParameters`, and passed `uConf.NextProtos` when building `chromeQUICClientHelloSpec`.
* **ConnectionState Metadata Preservation**: Forwarded `CurveID: tls.CurveID(s.CurveID)` and `ECHAccepted: s.ECHAccepted` in `utlsQUICConn.ConnectionState()`.
* **Strict TLS Configuration Validation**: Rejected unsupported `tls.Config` options (`VerifyConnection`, `GetConfigForClient`, `Certificates`, `GetCertificate`) in `utlsConfigFromStd`, and ensured `utlsConfigFromStd(nil)` sets `MaxVersion: utls.VersionTLS13` and `SessionTicketsDisabled: true`.
* **Transport Parameter Varint Parsing**: Implemented `splitTransportParameters` with `uint64(len(b)) < l` truncation checks, pre-allocated slice capacity, and `l > 0` guards to preserve wire ordering and roundtrip fidelity.

### Packet Buffer Pool Reclamation Across `Transport`, `baseServer`, `sendQueue`, `Conn`, and `packetPacker` (`transport.go`, `server.go`, `send_queue.go`, `connection.go`, `packet_packer.go`, `packet_packer_chaos.go`)
* **`Transport.handlePacket` / `handleNonQUICPacket` / `ReadNonQUICPacket` (`transport.go`)**: Replaced `MaybeRelease()` (a no-op when `refCount == 1`) with `if p.buffer != nil { p.buffer.Release() }` across empty packets, `ParseConnectionID` errors, stateless reset hits, `t.server == nil` drops, disabled/full non-QUIC queues, and after copying in `ReadNonQUICPacket`.
* **`baseServer` 0-RTT & Packet Drop Reclamation (`server.go`)**: Added `p.buffer.Release()` on `handlePacket` drops and `GenerateConnectionID` errors (`cancel(err)` + `p.buffer.Release()`), `defer p.buffer.Release()` in `sendRetry`, and `dropZeroRTTQueue(connID)` to release queued 0-RTT packet buffers on Retry, connection ID collision, and `refuseNewConn`.
* **`sendQueue` Reclamation & Nil Safety (`send_queue.go`)**: Released `p.Release()` on `<-h.runStopped` in `Send`, added early `if p == nil { return }` before `defer p.Release()` in `SendProbe`, and drained/released all queued buffers on fatal `Write` errors in `Run()`.
* **`packetPacker` & `Conn` Reclamation (`packet_packer.go`, `packet_packer_chaos.go`, `connection.go`)**: Acquired `Get1RTTSealer()` before `getPacketBuffer()` in `PackMTUProbePacket` and `PackPathProbePacket`, released buffers on errors in `packConnectionClose`, `PackCoalescedPacket`, `PackAckOnlyPacket`, `PackPTOProbePacket`, `packPTOProbePacket1RTT`, `PackMTUProbePacket`, and `PackPathProbePacket`, released probe buffers in `Conn.sendPackets`, and replaced per-packet `make([]byte, paddingLen)` allocations with shared `appendZeroPadding`.

### Queue Backing-Array Nil Resets, Timers, Bounds & Performance Hardening
* **Backing-Array Retention Clearing**: Zeroed dequeued/shrunk elements and cleared empty queue slices across `conn_id_generator.go`, `conn_id_manager.go`, `datagram_queue.go` (allocating only when queue has space and clearing on `CloseWithError`), `framer.go`, `http3/state_tracking_stream.go`, `internal/handshake/crypto_setup.go`, `internal/utils/ringbuffer/ringbuffer.go` (using `clear(r.ring)` and `var zero T`), `path_manager.go`, `path_manager_outgoing.go` (`NextPathToProbe`), `retransmission_queue.go`, `send_stream.go`, `receive_stream.go` (`s.currentFrameDone = nil`), and `streams_map_outgoing.go`.
* **Bounds & Validation Guards**:
  - `sni.go`: Fixed `if sniPos == -1` check when SNI `host_name` is missing.
  - `token_store.go`: Guarded `if s.capacity <= 0 || s.singleOriginSize <= 0` in `lruTokenStore.Put`.
  - `internal/ackhandler/lost_packet_tracker.go`: Checked `if t.maxLength <= 0 { return }` before slice-length comparison in `Add` and shifted elements in-place on full tracker.
  - `connection.go`: Guarded `s.config.MaxDatagramFrameSize > 0` instead of `!= 0` so negative values do not override `wire.MaxDatagramSize`.
  - `example/main.go`: Bounded `/demo/echo` request body reads with `io.LimitReader(r.Body, 10<<20)`.
  - `quicvarint/varint_test.go`: Converted `maxVarInt8+1` explicitly to `uint64` in `fmt.Sprintf` assertions so `quicvarint` tests compile cleanly on 32-bit architectures.
* **Timer Leaks & CRC Table Caching**:
  - `path_manager_outgoing.go` (`Path.Probe`) & `testutils/simnet/simconn.go` (`ReadFrom`): Reused/stopped `*time.Timer` instead of leaking `time.After` / per-iteration timers.
  - `qlog/types.go`: Cached `castagnoliCRC32Table` at package level instead of rebuilding it per datagram checksum call.

---

## Modified and Added Files Matrix

| File Path | Status | Category | Summary of Changes |
| :--- | :--- | :--- | :--- |
| `chrome_parrot.go` | **Added** | **Features** | Chrome parrot transport parameter overrides and `ZeroLengthConnectionIDGenerator`. |
| `config.go` / `config_test.go` | **Modified** | **Features** | `Config.ChromeParrot` defaulting, window clamping, and tests. |
| `interface.go` | **Modified** | **Features** | Exported `ChromeParrot`, `DisablePathManager`, `OmitMaxDatagramFrameSize`, `AssumePeerMaxDatagramFrameSize`, and `MaxDatagramFrameSize` on `Config`. |
| `connection.go` / `connection_test.go` | **Modified** | **Features & Bugfixes** | Wired `ChromeParrot` / `DisablePathManager` / congestion controller / datagram overrides (`> 0` guard), `InitialPacketSize`/`SetRemoteAddr`/`Config`, probe `buf.Release()`, and tests. |
| `crypto_stream.go` | **Modified** | **Features** | `PendingLen`, `WriteOffset`, `PopCryptoFrameTail`, and disabling default scrambling under `ChromeParrot`. |
| `packet_packer.go` / `packet_packer_test.go` | **Modified** | **Features & Bugfixes** | `ChromeParrot` coalescing/ACK-splitting/Initial splitting, `SetLastDatagramPadding`, `DatagramFrameMaxPeekTimes`, `appendZeroPadding`, and error-path buffer releases (`PackAckOnlyPacket`, `PackMTUProbePacket`, `PackPathProbePacket`, etc.). |
| `packet_packer_chaos.go` / `packet_packer_chaos_test.go` | **Added** | **Features & Testing** | Chrome chaos CRYPTO splitting, PING/padding shredding/shuffling, `appendZeroPadding`, and unit tests. |
| `congestion/interface.go` | **Added** | **Features** | Exported pluggable congestion control interfaces. |
| `monotime/time.go` | **Added** | **Features** | Exported monotonic clock wrapper. |
| `internal/ackhandler/cc_adapter.go` / `cc_adapter_ex.go` | **Added** | **Features** | External congestion controller adapters. |
| `internal/ackhandler/sent_packet_handler.go` / `_test.go` | **Modified** | **Features** | Chrome packet number length sizing and `SetLastDatagramPadding`. |
| `internal/ackhandler/lost_packet_tracker.go` | **Modified** | **Bugfixes** | `maxLength <= 0` guard and in-place shift on full tracker. |
| `internal/protocol/connection_id.go` / `packet_number.go` / `_test.go` | **Modified** | **Features** | `GenerateChromeConnectionIDForInitial` and `PacketNumberLengthForHeaderChrome`. |
| `internal/handshake/chrome_client_hello.go` | **Added** | **Features** | Chrome QUIC ClientHello spec with `X25519MLKEM768`, `CertCompressionBrotli`, ALPS, and GREASE ECH. |
| `internal/handshake/tls_conn.go` | **Added** | **Features** | `tlsQUICConn` abstraction over `crypto/tls` and `uTLS`. |
| `internal/handshake/tls_conn_utls.go` / `tls_conn_utls_test.go` | **Added** | **Features, Bugfixes & Testing** | uTLS `UQUICConn` adapter, `QUICErrorEvent` propagation, nil/`c.spec` safety, `NextProtos`, `CurveID`/`ECHAccepted` forwarding, strict config validation (`nil` `MaxVersion`/`SessionTicketsDisabled`), `splitTransportParameters`, and unit tests. |
| `internal/handshake/quic_event_go125.go` / `quic_event_go126.go` | **Modified** | **Bugfixes** | `newQUICErrorEvent` helper for Go 1.25 and Go 1.26+. |
| `internal/handshake/crypto_setup.go` / `_test.go` | **Modified** | **Features & Bugfixes** | `chromeParrot` client wiring and `NextEvent` slice element clearing. |
| `internal/wire/transport_parameters.go` | **Modified** | **Features** | `ChromeFingerprint` dispatch in `Marshal`. |
| `internal/wire/transport_parameters_chrome.go` / `_test.go` | **Added** | **Features & Testing** | Chrome transport parameter marshaler (shuffling, RFC 9368 `version_information`, `ORIG`, 8-byte GREASE ID) and unit tests. |
| `transport.go` / `transport_test.go` | **Modified** | **Features & Bugfixes** | `Transport.DisableGSO`, `ChromeParrot` Initial PN=1 / CID sizing, `p.buffer.Release()` across all drop/non-QUIC/stateless-reset/read paths, and regression tests. |
| `server.go` / `server_test.go` | **Modified** | **Bugfixes & Testing** | Buffer reclamation on drops, `GenerateConnectionID` errors, `sendRetry`, and `dropZeroRTTQueue` (Retry, collision, `refuseNewConn`), plus collision & 0-RTT queue drop tests. |
| `send_queue.go` / `send_queue_test.go` | **Modified** | **Bugfixes & Testing** | `Send` / `Run` / `SendProbe` buffer release and `SendProbe(nil, ...)` nil guard, plus unit tests. |
| `frame_sorter.go` / `_test.go` / `internal/utils/tree/*` / `internal/utils/streamframe_interval.go` | **Modified / Added** | **Features** | Tree-backed stream frame interval sorter. |
| `conn_id_generator.go` / `conn_id_manager.go` / `datagram_queue.go` / `framer.go` / `http3/state_tracking_stream.go` / `internal/utils/ringbuffer/ringbuffer.go` / `path_manager.go` / `path_manager_outgoing.go` / `receive_stream.go` / `retransmission_queue.go` / `send_stream.go` / `streams_map_outgoing.go` | **Modified** | **Bugfixes** | Dequeued element pointer clearing / nil resets, `datagramQueue` conditional alloc & close cleanup, and reusable/stopped timers in `Path.Probe`. |
| `sni.go` / `token_store.go` / `qlog/types.go` / `sys_conn.go` / `sys_conn_windows.go` / `sys_conn_windows_test.go` / `http3/server.go` / `testutils/simnet/simconn.go` / `example/main.go` | **Modified** | **Features & Bugfixes** | `sniPos == -1` guard, `token_store` capacity guard, cached `castagnoliCRC32Table`, `disableGSO` socket plumbing across `sys_conn*.go`, `http3/server.go` adjustments, `SimConn` timer cleanup, and `/demo/echo` `LimitReader`. |
| `quicvarint/varint_test.go` | **Modified** | **Bugfixes** | Explicit `uint64(maxVarInt8+1)` conversion in `fmt.Sprintf` assertions for 32-bit architectures. |
| `integrationtests/self/chrome_parrot_test.go` / `datagram_test.go` | **Added / Modified** | **Testing** | ChromeParrot integration tests (including Ed25519 rejection) and datagram integration tests. |
| `go.mod` / `go.sum` / `module_rename.sh` / `mockgen.go` / `mock_send_conn_test.go` / `internal/mocks/ackhandler/sent_packet_handler.go` | **Modified / Added** | **Dependencies & Tooling** | Module rename to `github.com/apernet/quic-go`, added `github.com/metacubex/utls v1.9.0-patch21` replaced with `github.com/zhfreal/utls v1.9.0-patch21` (plus indirect `brotli v1.0.6`, `circl v1.6.4`, `compress v1.17.9`, `x/exp`), and regenerated mocks. |
| `patch_statement.md` / `patched_statement.md` | **Added** | **Documentation** | Codebase change statement and `patched_statement.md -> patch_statement.md` symlink. |
