# NoTunDNS

**A VPN-free local DNS filtering API for Android (AOSP): declarative `DnsResolver` rules + an optional eBPF port 53/853 bypass guard, designed so local DNS filters and real VPNs (Tailscale, WireGuard, corporate VPNs) can finally coexist.**

NoTunDNS is an open design proposal (RFC) and a planned reference implementation for a
platform-level, local DNS filtering API on Android. Instead of forcing filter apps to
claim the single `VpnService` slot, the platform itself evaluates a declarative set of
domain rules inside the system `DnsResolver`, leaving the VPN slot free for actual VPNs.

> **Status:** Design phase (RFC v0.1). No code has landed yet. See
> [Project Status & Roadmap](#project-status--roadmap).

## Why NoTunDNS?

- **One VPN slot per profile.** Android's `VpnService`, introduced in Android 4.0
  (2011), allows only one active VPN per user profile. Starting a second VPN stops
  the first one.
- **Filters are not VPNs.** DNS filters, ad blockers, parental controls and antivirus
  web shields do not tunnel traffic anywhere. On non-rooted Android, however, a local
  `VpnService` is the only officially available way for them to intercept DNS
  queries, so they occupy the VPN slot anyway.
- **Users are forced to choose.** Anyone who wants both on-device filtering (for
  example an adult-content filter) and a real VPN such as Tailscale, WireGuard or a
  corporate VPN has to give up one of them today.
- **Private DNS works against interception.** When Private DNS (DNS-over-TLS) is
  enabled, DNS traffic is encrypted by the system, which makes packet-level DNS
  interception by local VPNs fragile.

NoTunDNS moves the filtering decision into the system resolver, *before* queries are
cached, encrypted or routed into a VPN, so filtering and VPNs no longer compete for
the same slot.

## Architecture at a Glance

```text
  Apps (getaddrinfo / android_getaddrinfofornet)
        |
        v
  +--------------------------------------------------------------+
  | DnsResolver (Mainline)                                       |
  |                                                              |
  |  DnsProxyListener  --->  [ NoTunDNS rule engine ]            |
  |  /dev/socket/dnsproxyd   reversed-label trie, per UID/netId  |
  |        |                       |                             |
  |        |                  block -> NXDOMAIN or 0.0.0.0 / ::  |
  |        v                       | allow                       |
  |  cache  ->  Private DNS (DoT/DoH) or plain DNS               |
  +--------------------------------------------------------------+
        |
        v
  Network / active VpnService (Tailscale, WireGuard, corporate VPN, ...)

  Optional kernel guard: eBPF (cgroup_skb / BpfNetMaps) drops direct
  outbound UDP/TCP 53 and TCP 853 from non-system UIDs, so apps cannot
  bypass the system resolver with hard-coded DNS servers.
```

- **Declarative rules.** The filter app does not inspect queries live. It uploads a
  rule set (exact domains, suffixes/subdomains, allowlist exceptions, per-UID
  exemptions) that the `DnsResolver` compiles and evaluates itself.
- **Primary hook: `DnsProxyListener`.** It sees the queried name in clear text, plus
  the calling `uid` and `netId`, before the cache and before Private DNS encryption.
  Filtering therefore also applies when Private DNS is enabled.
- **Optional guard: eBPF.** A small set of eBPF programs closes the raw DNS bypass
  (UDP/TCP 53) and DNS-over-TLS bypass (TCP 853) without a TUN interface.
- **VPN friendly.** Because nothing uses `VpnService`, any VPN can run at the same
  time. Allowlist and Split-DNS rules protect VPN-internal names such as `*.ts.net`.
- **Fail-safe.** If the filter app crashes or is stopped, the last active rule set
  stays in effect.

## Design Document

The full proposal is in [RFC-0001: Android Local DNS Filter API](docs/RFC-0001-local-dns-filter-api.md).
It covers the problem statement, goals and non-goals, the hybrid architecture, the
declarative rule model, an AIDL/Kotlin API sketch, the security and SELinux model,
trade-offs and known bypasses, the roadmap and a glossary.

## Project Status & Roadmap

| Milestone | Description | Status |
| --- | --- | --- |
| 1 | RFC v0.1 design document | Draft published in this repository |
| 2 | Standalone C++ `DnsFilterEngine` (rule compiler, reversed-label trie, matching) with GoogleTest unit tests | Planned |
| 3 | eBPF port 53/853 guard prototype, tested locally on a rooted device or VM | Planned |
| 4 | Minimal AOSP patch series (`DnsResolver`, framework/`Connectivity`, `Settings` UI, SELinux) and a bootable emulator / Cuttlefish image | Planned |
| 5 | Experimental [PBlock](https://github.com/Hazelsurai/PBlock) demo backend running alongside Tailscale | Planned |

## Non-Goals & Honest Limitations

- **Not a standalone APK.** NoTunDNS is a platform change. It cannot run on stock
  Android by simply installing an app; it requires a modified system image.
- **Stock Android adoption is unlikely in the short term.** New public platform APIs
  go through Google's internal API review, security review and long-term
  compatibility commitments. The realistic targets are custom ROMs such as
  LineageOS, GrapheneOS and CalyxOS, and the RFC as a reference design.
- **DNS-layer scope.** In-browser DNS-over-HTTPS (for example Chrome or Firefox
  Secure DNS), connections to hard-coded IP addresses, and other non-DNS channels
  are outside what a DNS filter can see.
- **Not a content inspection tool.** NoTunDNS filters domain names only; it does not
  inspect HTTP(S) traffic.

## License

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
