# Post-quantum cryptography (design, internal)

Status (2026-12-05): research done on the lab box (section 2), built and tested on the lab (sections 4, 6).
Target: Boundgate on OPNsense 26.7.10 / FreeBSD 15.1, the stock 26.7 packages.

**Rule (feedback-no-own-protocol-code): no cryptographic or protocol code of our own.** Boundgate only enables and
configures what the shipped components already implement (OpenSSL 3.5, strongSwan 6.1, OpenSSH 10.6, OpenVPN 2.7,
WireGuard). Where a component has no post-quantum mechanism, the gap is documented, not filled.

Related: [ipsec-design.md](ipsec-design.md), [wireguard-design.md](wireguard-design.md),
[openvpn-design.md](openvpn-design.md).

---

## 1. Threat model in one paragraph

The near-term risk is **harvest now, decrypt later**: traffic recorded today could be decrypted once a
cryptographically relevant quantum computer breaks the classical key exchange (ECDH / DH / X25519). The key
exchange is the part to protect first. **Authentication** (certificates, signatures, host keys) can only be attacked
live, during the handshake, so classical signatures stay acceptable until post-quantum signatures are broadly usable.
Symmetric ciphers with 256-bit keys (AES-256, ChaCha20) are considered sufficient.

The standard answer is a **hybrid** key exchange: a classical exchange (X25519 or an ECP group) plus ML-KEM
(FIPS 203). The session key depends on both, so it is at least as strong as the stronger one, and peers that do
not know ML-KEM fall back to the classical exchange alone.

---

## 2. What the shipped components support (lab box, 2026-12-05, read-only checks)

| Component | Version on the box | Post-quantum mechanism | Supported |
|---|---|---|---|
| OpenSSL (packages) | `openssl35` 3.5.10 (base: 3.5.9) | ML-KEM-512/768/1024; TLS 1.3 hybrid groups `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` (`openssl list -tls-groups`) | yes |
| Web GUI (lighttpd 1.4.85, mod_openssl, libssl.so.17) | | TLS 1.3 groups from OpenSSL; **default list already starts with X25519MLKEM768** | yes, already on |
| Captive portal (lighttpd zones) | same | same | yes, already on |
| Unbound 1.26.2 (DNS over TLS 853, DNS over HTTPS 443) | OpenSSL 3.5.10 | same, server and upstream forwarding | yes, already on |
| dnscrypt-proxy 2.1.15 | Go 1.27 crypto/tls | DoH to upstreams: X25519MLKEM768 by default since Go 1.24; the DNSCrypt protocol itself is X25519 only | DoH yes, DNSCrypt no |
| Squid 7.7 (policy proxy, inspection) | OpenSSL 3.5.10 | both sides use OpenSSL defaults (our squid.conf sets no `tls-dh` / groups) | yes, already on |
| OpenVPN 2.7.10 | OpenSSL 3.5.10 | control channel TLS 1.3 with hybrid groups; `--tls-groups` accepts hybrid names and OpenSSL tuple syntax (tested, 3.4) | yes, already on by default |
| HAProxy 3.2 (plugin) | OpenSSL 3.5.10 | OpenSSL defaults | yes (plugin, not configured by us) |
| OpenSSH 10.6p2 (sshd from packages) | | KEX `mlkem768x25519-sha256` (default, first), `sntrup761x25519-sha512`, also `mlkem768nistp256-sha256`; host key type `ssh-mldsa44-ed25519` (hybrid signature, stock generates `/conf/sshd/ssh_host_mldsa44_ed25519_key`) | yes, already on (KEX) |
| strongSwan 6.1.0 (charon) | plugins `ml` (strongSwan's own ML-KEM) and `openssl` | IKEv2 additional key exchanges (RFC 9370, IKE_INTERMEDIATE RFC 9242), methods `mlkem512/768/1024`, keywords `ke1_` .. `ke7_`; vici `list-sas` reports them as `ake1` .. `ake7` | yes, **not used by our proposals yet** |
| IKEv1 | | no additional key exchanges in IKEv1 | no |
| WireGuard (if_wg, wireguard-tools 1.0.20250521) | | protocol is X25519 only; the optional per-peer **pre-shared key** is mixed into the handshake and gives post-quantum resistance as long as the PSK itself was never sent over a classical channel | PSK yes |
| Rosenpass | not in the package set | separate project that rotates the WireGuard PSK with a PQ key exchange | not available (note only) |
| Certificates (PolicyCert, ACME) | OpenSSL 3.5 can make ML-DSA keys | browsers and most clients do not accept ML-DSA certificates yet; Let's Encrypt does not issue them | no (keep classical) |

Measured on the lab box (`openssl s_client` from the box itself):

| Service | Client offers | Negotiated |
|---|---|---|
| Web GUI :8443 | default (OpenSSL 3.5) | `X25519MLKEM768` |
| Web GUI | `-groups X25519` / `secp384r1` / TLS 1.2 | X25519 / secp384r1 / X25519 (classical still works) |
| Web GUI | `-groups SecP256r1MLKEM768` | handshake failure (not in OpenSSL's default server list) |
| Unbound DoH :443, DoT :853 | default | `X25519MLKEM768` |
| OpenVPN SSO callback :9443, captive portal :8000 | default | `X25519MLKEM768` |
| Policy proxy (CONNECT, splice) to pq.cloudflareresearch.com | curl (OpenSSL 3.5) | `kex=X25519MLKEM768` reported by the server |
| OpenVPN 2.7.10 loopback pair (`--dev null`) | defaults | X25519MLKEM768 (OpenVPN log line "key agreement") |
| OpenVPN, server `--tls-groups X25519MLKEM768:...:X25519...`, client classical only | | `x25519` (fallback works) |
| sshd | `ssh -Q kex` / `sshd -T` | `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512,...` (OpenSSH default) |

Reference firewall (the reference firewall OS 7.6.5, lab): IKEv2 phase 1 `addke1` .. `addke7`, values are the IANA transform IDs
(35 ML-KEM-512, 36 ML-KEM-768, 37 ML-KEM-1024, 0 = none, i.e. optional). That is the same RFC 9370 mechanism,
so a Boundgate <-> the reference firewall tunnel can negotiate ML-KEM.

---

## 3. Per area: support, interop risk, default

### 3.1 IPsec (IKEv2)

- **Mechanism**: RFC 9370 additional key exchange. The classical DH group stays in IKE_SA_INIT, ML-KEM runs in an
  IKE_INTERMEDIATE exchange (encrypted, can use IKE fragmentation, so the 1184-byte ML-KEM-768 key does not
  fragment IKE_SA_INIT). For CHILD SAs the additional exchange is used when PFS is on (rekeying, CREATE_CHILD_SA
  with IKE_FOLLOWUP_KE); the first CHILD SA comes from the IKE SA keys, which are already hybrid.
- **strongSwan proposal syntax**: `aes256-sha256-ecp384-ke1_mlkem768`. A peer without RFC 9370 support does not
  know transform type 6 and must reject that proposal (RFC 7296 3.3.6), so the classical fallback is a **second
  proposal without `ke1_`**, not `ke1_none` inside the same proposal.
- **Our generation**: "ML-KEM-768, classical fallback" = every phase 1 proposal twice, first with `ke1_mlkem768`,
  then without; strongSwan as responder prefers its configured order (charon.prefer_configured_proposals), so a
  capable peer gets the hybrid proposal. "Required" = only the `ke1_` proposals. Same for phase 2 when PFS is on.
- **Downgrade**: an attacker removing the hybrid proposal from IKE_SA_INIT is detected in IKE_AUTH (the AUTH
  payload signs the IKE_SA_INIT messages).
- **Interop risk**: peers that do not follow RFC 7296 and reject the whole SA payload because of an unknown
  transform type (instead of the one proposal). None known in the lab; tested against strongSwan 5.9.13 (no RFC
  9370) and the reference firewall OS 7.6.5 (RFC 9370). Larger IKE_SA_INIT (twice the proposals) stays well below 1280 bytes for the
  default proposal set.
- **IKEv1**: not possible; the setting is hidden for IKEv1 and "required" is rejected with IKEv1.
- **Native clients** (Windows, Apple, Android built-in): no ML-KEM in IKEv2 today; with the fallback default they
  connect classically. The client profile download refuses tunnels set to "required" for these clients.
- **Proposed default**: ML-KEM-768 with classical fallback, phase 1 and phase 2 (PFS). ML-KEM-1024 and
  "required" are selectable.

### 3.2 Web GUI (HTTPS) and SSH

- Both are **already hybrid by default** because the shipped libraries default to it. We make it explicit and
  visible: System Settings > Administration, "Post-quantum key exchange" (on by default) for HTTPS and SSH.
- On: HTTPS writes `Groups` `X25519MLKEM768:SecP256r1MLKEM768:SecP384r1MLKEM1024/X25519:secp256r1:x448:secp384r1:secp521r1/ffdhe2048:ffdhe3072`
  into lighttpd's `ssl.openssl.ssl-conf-cmd` (OpenSSL 3.5 tuples, like its default list: a client that supports a
  hybrid group gets it, with a HelloRetryRequest if it sent only an X25519 share); SSH keeps OpenSSH's default
  KEX list (hybrid first). Unlike the implicit default, SecP256r1MLKEM768 and SecP384r1MLKEM1024 are accepted too.
  Off: HTTPS the same list without the ML-KEM groups, SSH `KexAlgorithms` without `mlkem*` / `sntrup*`
  (stock field `system.ssh.kex`).
- **Interop risk**: none on the server side: a client that does not offer a hybrid group gets X25519 / ECDHE
  as before; TLS 1.2 clients are unaffected. (Known client-side issue: some old middleboxes drop the larger
  ClientHello of PQ-capable browsers. That depends on the client, not on the firewall.)
- No "hybrid only" mode: it would not add protection for capable clients (TLS 1.3 and SSH protect the negotiation
  against downgrade) and would lock out older API clients and scripts.
- **Default**: on.

### 3.3 OpenVPN

- Control channel TLS 1.3 with hybrid groups; data channel keys come from the TLS session (TLS-EKM in 2.6+), so they
  inherit the hybrid protection. tls-crypt / tls-auth keys are symmetric (256-bit), fine.
- Only TLS 1.3 sessions get a hybrid group; clients that negotiate TLS 1.2 stay classical.
- New per-instance setting **TLS Key Exchange**: "Hybrid ML-KEM, classical fallback" (default, writes
  `tls-groups *X25519MLKEM768:SecP256r1MLKEM768/*X25519:secp256r1:secp384r1`: two preference tuples, key shares
  for X25519MLKEM768 and X25519 as client) or "Classical only" (`X25519:secp256r1:secp384r1`). Server and client instances. Written by `PolicyOvpn\Apply::extraOptions` (no
  stock change).
- **Never** put `tls-groups` into exported client profiles: an OpenSSL < 3.5 client fails on unknown group names.
- **Interop risk**: none (fallback tested, 2.4).
- **Default**: hybrid preferred.

### 3.4 WireGuard

- No post-quantum key exchange in the protocol. The per-peer pre-shared key (`PresharedKey`, 256-bit) is mixed into
  every handshake; an attacker who later breaks X25519 still lacks the PSK. Protection holds only as long as the PSK
  is distributed outside the recorded classical channel (QR code / file shown on the firewall, typed on the device).
- Remote access devices: the PSK is part of the device configuration (QR / .conf), so generating it costs nothing.
  **Default: Generate for every new remote access peer** (Add device already did; now also New peer > Remote
  access device).
- Site to site peers: the other side must be configured with the same PSK, and our editor never shows a stored PSK
  again. An automatic PSK would leave the tunnel down if the administrator does not copy it. **Default stays
  None for site peers (user decision pending)**; the help text recommends one.
- Indicator: peer list and WireGuard Monitor show "Pre-shared key (post-quantum resistance)" per peer.
- Rosenpass: separate daemon that rotates the PSK with Classic McEliece + ML-KEM. Not packaged for FreeBSD /
  OPNsense; would be a plugin decision later. Note only.

### 3.5 DNS over TLS / HTTPS

- Unbound (DoT / DoH server, DoT forwarding) and dnscrypt-proxy DoH upstreams already negotiate hybrid with capable
  peers (OpenSSL 3.5 / Go 1.27 defaults). DNSCrypt protocol servers: classical only (protocol limit). No setting
  added; documented.

### 3.6 Web proxy and SSL inspection

- Squid uses OpenSSL defaults on both legs: the client leg (bumped connections, our generated certificates) and the
  server leg (Squid's own ClientHello) offer X25519MLKEM768; spliced connections pass the client's own handshake
  unchanged. No setting added; documented.

### 3.7 Certificates and signatures

- Keep classical (RSA / ECDSA) for certificates: ML-DSA certificates are not accepted by browsers or the usual
  clients yet, and authentication is not exposed to harvest now, decrypt later. Revisit when browsers and public
  CAs support ML-DSA (and composite) certificates.
- SSH host keys: the stock key set already includes `ssh-mldsa44-ed25519` (OpenSSH 10.6); clients that support it
  can use it, others use Ed25519 / ECDSA / RSA.

---

## 4. Build

| Area | Change | Files |
|---|---|---|
| IPsec | `pq_ke` on tunnel (phase 1) and selector (phase 2): `off`, `mlkem768` (default), `mlkem768_req`, `mlkem1024`, `mlkem1024_req`; Algorithms builds hybrid + classical proposals; editor select under the DH groups (IKEv2 only); validation (IKEv1, required); client profile refusal for "required" | `PolicyVpn/Algorithms.php`, `SwanctlConfig.php`, `Profiles.php`, model `PolicyVpn.xml` / `.php`, `TunnelsController.php`, `www/js/policy_vpn/tunnels.js` |
| IPsec monitor | `ake1..7` from vici: `pq` per IKE SA / CHILD SA, "PQ" badge in Phase 1 / selector rows, column "Key Exchange" | `scripts/policy_vpn/tunnelctl.py`, `Api/MonitorController.php`, `www/js/policy_vpn/monitor.js` |
| GUI + SSH | System Settings > Administration "Post-quantum key exchange"; lighttpd `Groups`; sshd KEX via stock `system.ssh.kex` | `Policy/Api/SystemSettingsController.php`, `system_settings.volt` / form, `plugins.inc.d/webgui.inc` (stock change) |
| OpenVPN | instance field `tls_groups` (`hybrid` / `classical`), written in `extraOptions` | `PolicyOvpn.xml`, `PolicyOvpn/Apply.php`, `www/js/policy_ovpn/*` |
| WireGuard | new remote access peers default to Generate PSK; `psk` flag in monitor rows | `www/js/policy_wireguard/wireguard.js`, `monitor.js`, `Api/MonitorController.php` |
| Tests | PHP unit test of the proposal builder; integration check `pqc` (GUI hybrid + classical, SSH hybrid + classical KEX, OpenVPN loopback pair, two strongSwan IKE SAs over loopback: hybrid, fallback, required vs off) | `boundgate/tests/pqc_algorithms_test.php`, `boundgate/ci/tests/integration.py` |

## 5. Decisions

| # | Question | State |
|---|---|---|
| 1 | IPsec default ML-KEM-768 with classical fallback (also applies to existing tunnels: the field default) | shipped: fallback verified against strongSwan 5.9.13 (lab tunnels osp-t1 / osp-t6 re-established classically), hybrid verified between strongSwan 6.1 connections (CI check pqc). the reference firewall OS 7.6.5 interop not testable on the eval VM (DES only, policy limit) |
| 2 | WireGuard site to site peers: generate a PSK by default (then it must be shown once and copied to the other side) | open, asked the user; default None until then |
| 3 | "Hybrid only" modes for GUI / SSH | not offered (no gain, lock-out risk) |

## 6. Test record (lab, 2026-12-05)

- Deployed with `deploy.sh -q` (lock `pqc`), `configctl policy_vpn apply`: swanctl loaded all connections; charon
  logs `KE1_ML_KEM_768` in the parsed proposals. osp-t1 / osp-t6 (the Linux test host, strongSwan 5.9.13) re-established
  with `ECP_384` only (fallback); lab-lx was down before and after.
- `pqc_ipsec.py` on the lab charon (vici, test connections only, removed afterwards): fallback <-> required:
  ake1 `ML_KEM_768`; fallback <-> off: established, no ake; off <-> required: refused; ML-KEM-1024 required:
  `ML_KEM_1024`.
- the reference firewall 7.6.5 (eval): `addke1 36` accepted in the CLI, but the eval licence offers only DES proposals and no
  further firewall policy (the reference firewall OS needs one for the tunnel interface): no interop result; test objects removed.
- Web GUI after `webgui restart`: default client X25519MLKEM768, SecP256r1MLKEM768 accepted, X25519 / secp384r1 /
  TLS 1.2 classical. System Settings off: Groups classical, sshd `KexAlgorithms` classical (mlkem refused); on
  again: config.xml without `classical_kex` / `ssh.kex`, mlkem768x25519 / sntrup761x25519 / curve25519 negotiate.
- OpenVPN: every lab instance renders the hybrid `tls-groups`; instance "OpenVPN" restarted with it
  (Initialization Sequence Completed). Loopback pairs (`--dev null`): hybrid <-> hybrid X25519MLKEM768, hybrid
  server <-> classical client x25519.
- Unit test `pqc_algorithms_test.php` on the box: 22 passed.
- Screens: lab `vm/shots/pqc/`, docs demo `post-quantum/*` (pages.txt).
