# ssh

SSH-2.0 transport + userauth + connection protocol, pure vāṇी,
hardware-agnostic. Built for [Dhruva OS](https://github.com/enthusiasticgeek/dhruvaos)'s
Pi 1 kernel (real, passwordless remote-debugging access), matching the
same "extract the pure protocol logic into a shared kosh package"
discipline as `vani-tls13`.

## Scope

Fixed algorithm set, no negotiation among alternatives — this targets
one specific, modern, secure configuration rather than general-purpose
SSH server compatibility:

- KEX: `curve25519-sha256`
- Host key: `ssh-ed25519`
- Cipher (both directions): `chacha20-poly1305@openssh.com` — AEAD, so
  no separate MAC algorithm
- Userauth: `publickey` only (no passwords)

## Verification methodology

Every wire-format detail (exchange hash construction, key derivation,
`chacha20-poly1305@openssh.com` packet framing including its two
*different* padding-alignment rules for the unencrypted vs. AEAD
phases) was verified against a **real, unmodified OpenSSH 10.0
client**, not just RFC/spec text. A from-scratch Python reference
implementation was built first specifically to nail down exact byte
layout — 3 real protocol bugs were found and fixed against the real
client this way (a missing outer string-wrap on the host-key blob in
the exchange hash, and the two padding-formula differences above).
Once the Python reference completed a full real handshake +
passwordless publickey auth + `exec` channel against real `ssh`, this
package's own vani functions were cross-verified against that proven
reference using generated test vectors (see this repo's own commit
history for the exact vectors and native-LLVM-link probe technique
used, since `vanic run`'s JIT can't resolve this package's
unimplemented `extern "C"` heap-pointer symbols standalone).

## Dependencies

Vendored at `./vendor/<name>`, direct relative `use`, not `vani.toml`
`[deps]` — see `vani-tls13`'s own README for why (BUG-234).

- [`crypto_hash`](https://github.com/enthusiasticgeek/vani-crypto-hash) — SHA-256 for the exchange hash and key derivation.
- [`curve25519`](https://github.com/enthusiasticgeek/vani-curve25519) — X25519 KEX, Ed25519 host-key sign/verify.
- [`chacha20_poly1305`](https://github.com/enthusiasticgeek/vani-chacha20-poly1305) — `chacha20_block_legacy` (Bernstein's original 64-bit-nonce/64-bit-counter construction, added specifically for this package — SSH does NOT use the RFC 8439 variant `chacha20_block` implements) + the existing `Poly1305Ctx` streaming MAC.

## API (core crypto layer — DONE)

```
// Wire-format helpers
fn ssh_write_u8/u32(buf: mut ref i64, off: i64, v: u32) -> i64
fn ssh_read_u32(buf: mut ref i64, off: i64) -> u32
fn ssh_copy(dst: mut ref i64, dst_off: i64, src: mut ref i64, src_off: i64, n: i64) -> i64
fn ssh_write_string_heap(buf: mut ref i64, off: i64, src: mut ref i64, n: i64) -> i64
fn ssh_write_mpint_heap(buf: mut ref i64, off: i64, src: mut ref i64, src_off: i64, n: i64) -> i64

// Exchange hash (RFC 8731 / OpenSSH kexgen.c) + RFC 4253 7.2 key derivation
fn ssh_kex_hash(vc, vc_len, vs, vs_len, ic, ic_len, is_, is_len, ks, ks_len, qc32, qs32, k_shared32, out32) -> i64
fn ssh_derive_key(k_shared32: mut ref i64, h32: mut ref i64, letter: u32, session_id32: mut ref i64, out: mut ref i64, need_bytes: i64) -> i64

// chacha20-poly1305@openssh.com packet cipher
fn ssh_poly1305_key(main_key32: ref [u8; 32], seqnr: u32) -> [u8; 32]
fn ssh_chacha_length_xor(header_key32: ref [u8; 32], seqnr: u32, data: mut ref i64, off: i64) -> i64
fn ssh_chacha_payload_xor(main_key32: ref [u8; 32], seqnr: u32, data: mut ref i64, off: i64, span_len: i64) -> i64
fn ssh_poly1305_tag(poly_key32: ref [u8; 32], data: mut ref i64, span_len: i64) -> [u8; 16]
```

**Still to come**: KEXINIT/ECDH_REPLY message builders, userauth
(publickey) request parsing + signature verification, connection-layer
(channel open/request/data) message handling, then wiring into
DhruvaOS's Pi 1 kernel and real QEMU-port-forwarded OpenSSH interop
testing.
