#pragma once

// FreeInk SDK — TLS 1.3 secure client.
//
// WHY: the precompiled mbedTLS shipped in the ESP-IDF/pioarduino package has
// TLS 1.3 compiled out as empty stubs (PSA crypto prerequisites disabled), so
// WiFiClientSecure / esp_http_client cannot reach TLS-1.3-only servers
// (e.g. KOSync at kosync.ak-team.com:3042 — handshake fails with
// -0x7780 MBEDTLS_ERR_SSL_FATAL_ALERT_MESSAGE). A -D Kconfig flag can't change a
// precompiled .a, and a custom_sdkconfig rebuild fails on managed-component
// dependencies. The only fix that doesn't rebuild ESP-IDF is to bring our own
// TLS stack compiled from source: wolfSSL, which supports TLS 1.3 + PSA.
//
// SecureClient is an Arduino Client wrapping a wolfSSL session over a plain
// WiFiClient transport, independent of system mbedTLS.
//
// OPT-IN: enable with -DFREEINK_NET_WOLFSSL=1 and add wolfSSL to lib_deps. With
// the flag off, this compiles to an inert no-op (connectSecure() returns false)
// so the rest of the SDK builds without the wolfSSL dependency present.

#include <Arduino.h>
#include <Client.h>
#include <WiFiClient.h>

#include <functional>
#include <utility>

namespace freeink {

// True when `host` (a name or an IP literal) resolves; logs a failure.
// Arduino-ESP32 3.3.x NetworkClient::connect(host) treats a failed lookup as
// success and waits out the connect timeout on 0.0.0.0, so check this first.
bool hostResolves(const char* host);

class SecureClient : public Client {
 public:
  SecureClient() = default;
  ~SecureClient() override;

  // Return true to abandon an in-progress connect.
  using AbortCallback = std::function<bool()>;

  // Certificate / verification configuration (applied before connect()).
  void setCACert(const char* rootCA);
  void setInsecure();  // skip peer verification (testing only)

  // Polled during connect(): between the TCP connect and the handshake, on
  // every handshake round-trip, and between the two handshake attempts. A
  // caller that drives its own input loop can use this both to cancel and to
  // keep that loop running, the same way the read paths already do.
  //
  // It cannot interrupt the blocking TCP connect itself, so the longest
  // uninterruptible stretch is one setConnectionTimeout() window rather than
  // the four that a failing connect() can otherwise spend.
  void setAbortCallback(AbortCallback cb) { _shouldAbort = std::move(cb); }

  // Bulk downloads: pre-grow this connection's wolfSSL input buffer after
  // request text has been sent/freed, before reading response headers. Requires
  // the consumer's verified FREEINK_WOLFSSL_RETAIN_INPUT_BUFFER patch; otherwise
  // a no-op. Skips negotiated small records, pending data, and a concurrent
  // reservation. OOM falls back to ordinary record growth. wolfSSL owns/frees
  // the buffer, including on cancellation/error. Client calls must be serialized.
#if defined(FREEINK_NET_WOLFSSL)
  void reserveFullRecord();
#else
  void reserveFullRecord() {}
#endif

  // True when the last connect() returned because the abort callback fired
  // rather than because the connection failed.
  bool aborted() const { return _aborted; }

  // Connect and perform a TLS 1.3 handshake to host:port (uses the SNI host).
  int connect(IPAddress ip, uint16_t port) override;
  int connect(const char* host, uint16_t port) override;

  size_t write(uint8_t b) override;
  size_t write(const uint8_t* buf, size_t size) override;
  int available() override;
  int read() override;
  int read(uint8_t* buf, size_t size) override;
  int peek() override;
  void flush() override;
  void stop() override;
  uint8_t connected() override;
  operator bool() override { return connected(); }

  // True if the library was built with wolfSSL TLS 1.3 support enabled.
  static bool tls13Available();

  // wolfSSL_get_error() code from the read that ended the session, or 0 while healthy.
  // A mid-stream death is otherwise indistinguishable from a clean peer close by the
  // time it reaches a caller — both just stop the body — and this is the number that
  // tells them apart (MEMORY_E is -125, i.e. the receive buffer for an incoming record
  // could not be allocated). It was already being captured and printed to Serial, which
  // on a serial-less device meant the one diagnostic that matters was never visible.
  int lastReadError() const { return _lastReadErr; }

  // wolfSSL_get_error() code from the handshake that failed, or 0 if the last connect()
  // completed one. lastReadError() covers only the body: it is set from read(), so a
  // handshake that never completed always reported 0 there and every such failure in a
  // capture looked identical -- out of memory, a peer that refused, and a timeout all
  // printed tlsErr=0. A WANT_READ/WANT_WRITE value here means the deadline expired,
  // since the fatal path can never store one.
  int lastHandshakeError() const { return _lastHandshakeErr; }

  // True when the last handshake resumed a cached session instead of running a full one.
  // This is the only way to tell the two apart from a log: both end in "handshake ok".
  bool sessionResumed() const { return _resumed; }

  // Phase split of the last connect(), so a caller's end-to-end "time to first byte"
  // number can be attributed. Session tickets cut the TLS leg to ~90ms, at which point
  // the leg that dominates a resumed download's per-hop cost is NOT this class's --
  // without the split there is no way to tell client-side setup from server think time.
  // tcpConnectMs covers DNS + the TCP SYN exchange; dnsMs is the name-lookup part of it,
  // set even when the lookup or the connect then failed.
  uint32_t tcpConnectMs() const { return _tcpMs; }
  uint32_t dnsMs() const { return _dnsMs; }
  uint32_t tlsHandshakeMs() const { return _tlsMs; }

 private:
  int connectWithMethod(const char* host, uint16_t port, void* method, const char* label);
  // Hand the finished session to the one-slot cache (called from stop(), before the
  // WOLFSSL object is freed) / take it back for host:port. See the cache notes in the .cpp.
  void saveSession();
  bool restoreSession(const char* host, uint16_t port);
  // stop(), plus eviction of the cached session when this handshake had restored one.
  void failHandshake();

  // Polls _shouldAbort and latches _aborted so callers can tell a cancel from
  // a failure after connect() returns 0.
  bool abortRequested();

  WiFiClient _transport;
  AbortCallback _shouldAbort;
  bool _aborted = false;
  bool _tcpConnected = false;  // the last connectWithMethod() reached the handshake
  const char* _rootCA = nullptr;
  bool _insecure = false;
  void* _ssl = nullptr;  // WOLFSSL* (opaque to keep wolfSSL headers out of here)
  void* _ctx = nullptr;  // WOLFSSL_CTX*
  bool _connected = false;
  int _lastReadErr = 0;       // see lastReadError()
  int _lastHandshakeErr = 0;  // see lastHandshakeError()
  // Host of the session currently owned by _ssl, recorded only once the handshake
  // succeeds so that stop() files the session under the right key. A name that does not
  // fit is never cached: a truncated key could alias two hosts onto one session.
  char _host[64] = {0};
  uint16_t _port = 0;
  bool _resumed = false;     // see sessionResumed()
  bool _usedStored = false;  // this connect restored a cached session
  uint32_t _tcpMs = 0;       // see tcpConnectMs()
  uint32_t _dnsMs = 0;       // see dnsMs()
  bool _tcpFailed = false;   // the last attempt never opened a socket (DNS or TCP)
  uint32_t _tlsMs = 0;       // see tlsHandshakeMs()
};

// Receive-side timing across every SecureClient, for telling a TCP-bound transfer from a
// TLS-bound one. Raw = ciphertext bytes the transport handed wolfSSL. A gap is the time
// between two raw reads that carried data; a burst is a run of reads with gaps under
// RX_BURST_GAP_MS. A window-limited stream shows bursts near the TCP window with ~RTT gaps;
// a lossy one shows holes of a retransmission timeout. Single-task use only.
struct TlsRxStats {
  static constexpr uint32_t RX_BURST_GAP_MS = 20;
  static constexpr int GAP_BUCKETS = 6;  // <5, <20, <100, <300, <1000, >=1000 ms
  uint32_t rawBytes = 0;
  uint32_t rawReads = 0;
  uint32_t wantRead = 0;  // transport polled with nothing waiting
  uint32_t gaps[GAP_BUCKETS] = {};
  uint32_t maxGapMs = 0;
  uint32_t bursts = 0;
  uint32_t maxBurstBytes = 0;
  uint32_t decryptUs = 0;  // inside wolfSSL_read calls that returned plaintext
  uint32_t maxDecryptUs = 0;
  uint32_t plainReads = 0;
};
void tlsRxStatsReset();
TlsRxStats tlsRxStats();

// Reusable backing block for wolfSSL's per-record receive buffer.
//
// WHY: wolfSSL frees its dynamic input buffer after every record it hands to the
// application (ReceiveData -> ShrinkInputBuffer, internal.c:24858) and allocates a
// fresh one for the next record (GrowInputBuffer -> XMALLOC(size + usedLength + align),
// internal.c:10784). So every incoming record needs one CONTIGUOUS allocation of its own
// size, and mid-transfer an X3 has only ~2.2KB of contiguous heap to offer.
//
// The peer does not send one record size: it ramps, and it restarts the ramp on every new
// connection. Measured against the real origin with scripts/tls_record_probe.py over
// HTTP/1.1 -- 1,386 bytes for the first ~60KB, 4,246 to ~230KB, then 16,401. A hop
// therefore clears the first phase and dies on the step to 4,246, which is why the
// smallest hop ever captured is 51,731 bytes against 37 x 1,386 = 51,282.
//
// This block is sized for that step, not for the 16KB ceiling. See SLAB_SIZE in the .cpp
// for why nothing between 5KB and 16.4KB is worth buying.
//
// Buying one block up front and serving those requests out of it turns the free/alloc
// cycle into a flag toggle, so after the first success it cannot fail again. Requests
// outside the record-size band go straight to malloc, so nothing else is affected.
//
// Scoped by RAII: while no lease is held the block does not exist and wolfSSL allocates
// exactly as it does today, which keeps connections that never stream a large body
// (KOSync, OPDS feed fetches) on the unchanged path.
class TlsRecordSlab {
 public:
  TlsRecordSlab();   // buys the block (and installs the allocators) on the first lease
  ~TlsRecordSlab();  // releases both when the last lease goes away
  TlsRecordSlab(const TlsRecordSlab&) = delete;
  TlsRecordSlab& operator=(const TlsRecordSlab&) = delete;

  // False when the block could not be bought: every allocation then behaves as before.
  bool active() const { return _owned; }

  static size_t size();      // bytes in the block
  static uint32_t hits();    // record-band requests served from the block
  static uint32_t misses();  // record-band requests that fell through to malloc
  // Largest request the block could not serve, whether because it was already taken or
  // because it exceeded size(). Non-zero alongside a MEMORY_E is what says the block is
  // mis-sized rather than mis-aimed.
  static uint32_t largestMiss();

 private:
  bool _owned = false;
};

}  // namespace freeink
