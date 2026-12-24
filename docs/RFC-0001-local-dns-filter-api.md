# RFC-0001: Android Local DNS Filter API (NoTunDNS)

| Field | Value |
| --- | --- |
| RFC | RFC-0001 |
| Title | Android Local DNS Filter API |
| Project | NoTunDNS |
| Status | Draft v0.1 |
| Target | AOSP / Android 15-17, Connectivity and DnsResolver Mainline modules |
| License | Apache-2.0 |

## Abstract

Android apps that filter DNS queries locally (ad blockers, parental controls,
adult-content filters, antivirus web shields) must today use `VpnService`, which
occupies the single VPN slot available per user profile. This RFC proposes a
dedicated, declarative, platform-level DNS filtering API that runs inside the system
`DnsResolver`, optionally complemented by a small eBPF guard that prevents bypasses
through direct DNS traffic. The design lets local DNS filters and real VPNs such as
Tailscale, WireGuard or corporate VPNs run at the same time, without giving the
filter app a live stream of the user's DNS queries.

## Table of Contents

1. [Motivation & Problem Statement](#1-motivation--problem-statement)
2. [Goals & Non-Goals](#2-goals--non-goals)
3. [Hybrid Architecture](#3-hybrid-architecture)
4. [Declarative Rule Model & Interoperability](#4-declarative-rule-model--interoperability)
5. [Platform API & AIDL Sketch](#5-platform-api--aidl-sketch)
6. [Security, Permissions & SELinux Model](#6-security-permissions--selinux-model)
7. [Trade-offs, Pros & Cons, and Known Bypass Boundaries](#7-trade-offs-pros--cons-and-known-bypass-boundaries)
8. [Implementation Roadmap & PBlock Demonstration Plan](#8-implementation-roadmap--pblock-demonstration-plan)
9. [Glossary of Technical Terms](#9-glossary-of-technical-terms)

## 1. Motivation & Problem Statement

### 1.1 Background

`VpnService` was added in Android 4.0 (API level 14, 2011). It exposes a TUN
interface to user-space apps and is restricted to one active VPN per user profile.
This restriction is reasonable for real VPNs: it avoids routing conflicts and loops,
keeps it obvious to the user which app can see their traffic, and limits the battery
and performance cost of user-space packet copying.

### 1.2 The mismatch

Many popular apps are not VPNs at all. Local DNS filters, ad blockers, parental
controls and antivirus web shields only need to decide whether a domain name should
resolve. Because Android offers no dedicated, root-free API for local DNS or packet
filtering, these apps create a local `VpnService` and inspect DNS packets there.
The side effects are:

- **Mutual exclusion with real VPNs.** Enabling Tailscale, WireGuard or a corporate
  VPN stops the filter, and vice versa.
- **Over-broad access.** A TUN-based filter technically sits on the path of all
  traffic, even if it only cares about DNS.
- **Fragility with Private DNS.** With Private DNS (DNS-over-TLS) enabled, system DNS
  traffic is encrypted, which complicates packet-level DNS interception.
- **Overhead.** Every intercepted packet crosses the kernel/user-space boundary
  twice, which costs battery and can reduce MTU.

### 1.3 Existing alternatives

| Approach | Needs VPN slot? | Sees Private DNS queries? | Per-app (UID) awareness | User control / visibility | Main drawbacks |
| --- | --- | --- | --- | --- | --- |
| Local `VpnService` filter | Yes | Limited; encrypted DoT is opaque at packet level | Possible via UID lookups, costly | VPN consent dialog, key icon | Conflicts with real VPNs; TUN overhead |
| System Private DNS (DoT/DoH to a filtering resolver) | No | Yes (it *is* the resolver path) | No | Private DNS settings | Requires a remote filtering resolver; network-dependent; no local rules; can be bypassed by changing settings |
| `AccessibilityService` (reading browser address bars) | No | Not DNS-based | Per-window only | Accessibility consent | Browser-specific, fragile, privacy-invasive, not system-wide |
| **NoTunDNS** | **No** | **Yes, evaluated before encryption** | **Yes (caller UID and netId available)** | **Dedicated role consent and status indicator** | **Requires a platform change; not available on stock Android** |

### 1.4 Community demand

Users and developers regularly ask for local filtering and real VPNs to work
together. For example, a request specifically about running a local filter alongside
a real VPN was filed in September 2026
([Google Issue Tracker #556517107](https://issuetracker.google.com/issues/556517107)).
There is no public roadmap for such an API.

## 2. Goals & Non-Goals

### 2.1 Goals

1. Provide a system API through which exactly one user-approved filter app can
   install a **declarative** set of domain rules.
2. Evaluate those rules inside the system `DnsResolver`, before caching and before
   Private DNS encryption, for every app that uses the system resolver.
3. Work correctly while any `VpnService`-based VPN is active, including VPNs with
   Split-DNS.
4. Keep filtering active even if the filter app is killed, crashes or is not running.
5. Optionally prevent trivial bypasses through direct UDP/TCP port 53 and
   DNS-over-TLS on port 853 using eBPF.
6. Give users explicit consent, clear visibility and the ability to disable the
   filter at any time; support managed devices and parental controls.
7. Protect privacy: the filter app must not receive a live stream of DNS queries.
8. Be implementable as a small, reviewable patch series against the Connectivity and
   DnsResolver Mainline modules.

### 2.2 Non-Goals

- Running on unmodified stock Android as an installable app.
- Inspecting or filtering HTTP(S) content, TLS payloads or in-browser
  DNS-over-HTTPS.
- Replacing `VpnService` or changing how real VPNs work.
- Supporting more than one active filter app at a time.
- Proposing a Google Play policy or distribution model.

## 3. Hybrid Architecture

### 3.1 Overview

NoTunDNS uses a hybrid design:

1. **Domain filtering in `DnsResolver`.** The primary hook sits at
   `DnsProxyListener`, the entry point of the `DnsResolver` daemon that receives
   `getaddrinfo`/`res_query` requests from apps over `/dev/socket/dnsproxyd`. At this
   point the queried name is still in clear text, and the request carries the
   calling `uid` and `netId`. This is before the resolver cache, before Private DNS
   (DoT/DoH) encryption and before VPN routing.
2. **Optional bypass guard in the kernel.** A small set of eBPF programs attached
   through the existing `BpfNetMaps` infrastructure (for example `cgroup_skb` or
   `cgroup/sendmsg` hooks) can drop or reject direct outbound UDP/TCP port 53 and
   TCP port 853 traffic from non-exempt UIDs, so apps cannot trivially bypass the
   system resolver with hard-coded DNS servers.

### 3.2 Why `DnsProxyListener`

- It is the first point in the resolver where the full query name, the caller UID
  and the network are known together, which makes per-app and per-network
  exceptions clean.
- It sees queries that will later be sent over Private DNS, so filtering is
  independent of DNS encryption.
- It does not depend on `VpnService`, so it coexists with any VPN.
- Rule evaluation happens in a long-running system daemon, so the filter app does
  not need to be awake and no per-query IPC is required.

Alternative hook locations that were considered and rejected as the primary hook:

| Location | Reason not chosen as primary hook |
| --- | --- |
| Bionic `libc` (`getaddrinfo`) | Runs inside every app process; rules would need to be distributed to all processes; apps with their own DNS client bypass it |
| Kernel eBPF only | eBPF verifier limits make large domain lists and variable-length DNS parsing hard; cannot see names inside encrypted DNS |
| Netfilter (`nf_tables` + `NFQUEUE`) | Only sees plain DNS packets; adds kernel/user-space round trips; netfilter is being phased out in favor of eBPF in AOSP |

### 3.3 Architecture diagram

```text
 +------------------+     +-------------------+      +----------------------+
 | Filter app       |     | System apps       |      | Apps (any UID)       |
 | (ROLE_DNS_FILTER)|     | Settings,         |      +----------+-----------+
 +--------+---------+     | PermissionContr., |                 |
          | rules         | SystemUI          |                 | getaddrinfo
          v               +---------+---------+                 v
 +------------------------+---------+------------------+  /dev/socket/dnsproxyd
 | system_server: ConnectivityService                  |         |
 |  - role / permission checks                         |         v
 |  - persists active rule snapshot        +-----------+-----------------------+
 |  - pushes snapshot to DnsResolver       | DnsResolver (Mainline)           |
 +--------------------+--------------------+  DnsProxyListener                |
                      | sealed memfd       |     |                            |
                      +------------------->|     v                            |
                                           |  NoTunDNS rule engine            |
                                           |  (reversed-label trie, UID map)  |
                                           |     | blocked      | allowed     |
                                           |     v              v             |
                                           |  NXDOMAIN /     cache -> Private |
                                           |  0.0.0.0, ::    DNS or plain DNS |
                                           +--------------------+-------------+
                                                                |
                                                                v
                                            Network or active VpnService (TUN)
 +----------------------------------------------------------------------------+
 | Kernel: optional eBPF guard (cgroup_skb / BpfNetMaps)                      |
 |   drop/reject UDP/TCP 53 and TCP 853 from non-exempt UIDs                  |
 +----------------------------------------------------------------------------+
```

### 3.4 Sequence: allowed and blocked lookups

```text
 App            DnsProxyListener     Rule engine        Cache / upstream
  |  query a.example.com  |               |                   |
  |---------------------->|-------------->|                   |
  |                       |   allowed     |                   |
  |                       |<--------------|                   |
  |                       |---------------------------------->| resolve
  |<----------------------|<----------------------------------| answer
  |
  |  query ads.example.net|               |                   |
  |---------------------->|-------------->|                   |
  |                       |  blocked      |                   |
  |                       |<--------------|                   |
  |<----------------------| NXDOMAIN (+ EDE 17 Filtered)      |
```

### 3.5 Sequence: rule update

```text
 Filter app        ConnectivityService        DnsResolver
  | setRules(snapshot fd) |                        |
  |---------------------->| check role + caller    |
  |                       | validate + persist     |
  |                       |----------------------->| compile new trie
  |                       |                        | atomic swap
  |                       |                        | flush DNS cache
  |<----------------------| success                |
```

## 4. Declarative Rule Model & Interoperability

### 4.1 Decision model

NoTunDNS is **declarative**: the filter app uploads rules, and the platform
evaluates them. The filter app is never called for individual queries. Compared
with a live Binder callback, this means:

- no per-query IPC latency and no wake-ups of the filter app in Doze;
- resolution keeps working if the filter app crashes;
- the filter app cannot observe which domains the user looks up.

### 4.2 Rule types

| Rule type | Meaning | Example |
| --- | --- | --- |
| `exact` | Matches only the given name | `ads.example.com` |
| `suffix` | Matches the given name and all of its subdomains | `tracker.example` matches `tracker.example` and `cdn.tracker.example` |
| `allowlist` | Exception that overrides block rules | `updates.example.com` |
| UID exemption | Apps (by package/UID) excluded from filtering | the filter app itself, system components |
| Network/VPN exception | Names or suffixes excluded while resolved on a given network or VPN | `*.ts.net` |

### 4.3 Matching and precedence

Rules are stored in a **reversed-label trie (radix tree)**: `ads.example.com` is
stored as `com` -> `example` -> `ads`. A lookup walks the labels of the queried
name from the top-level domain downward, which makes suffix matching natural and
keeps lookup cost proportional to the number of labels, not to the number of rules.

Precedence, from highest to lowest:

1. Built-in protected names (see [Section 6.4](#64-self-protection)) - always allowed.
2. UID exemptions and network/VPN exceptions - allowed for the matching scope.
3. `allowlist` rules - allowed.
4. `exact` and `suffix` block rules - blocked.
5. Default - allowed.

Domain names are normalized before matching: converted to lowercase, stripped of a
trailing dot, and converted from internationalized (IDN/Unicode) form to ASCII
Punycode. Invalid names are rejected when rules are installed.

### 4.4 Transport and updates

- **Compiled binary snapshot.** The filter app serializes rules into a compact
  binary snapshot and passes it as a file descriptor. The platform stores or
  forwards it through a **sealed `memfd`**, exposed to apps as a
  `ParcelFileDescriptor`. This avoids the Binder transaction size limit (about
  1 MB), so large lists with hundreds of thousands of entries can be installed.
- **Validation.** `ConnectivityService` and `DnsResolver` validate snapshot
  format, version, size limits and rule syntax before accepting it. A malformed
  snapshot is rejected and the previous rule set stays active.
- **Atomic swap.** `DnsResolver` compiles the snapshot into a new trie and swaps
  it in atomically, so queries never observe a partially updated rule set.
- **Cache flush.** Whenever rules are updated or cleared, the `DnsResolver` cache
  is flushed. Otherwise a previously resolved blocked domain could keep resolving
  from cache for the remaining TTL.
- **Persistence and fail-safe behavior.** The active snapshot is persisted by
  `ConnectivityService` and re-applied when `DnsResolver` restarts or the device
  reboots. If the filter app crashes, is force-stopped or is not running, the last
  active rule set stays in effect. Rules are removed only by an explicit clear from
  the filter app, by the user disabling the filter, or by the filter app losing the
  role or being uninstalled (behavior on uninstall is configurable; see open
  questions).

### 4.5 Responses

Blocked queries produce one of two configurable responses, applied consistently to
IPv4 (`A`) and IPv6 (`AAAA`) and to other query types:

- **`NXDOMAIN`** - the name does not exist.
- **Null address** - a `NOERROR` answer with `0.0.0.0` for `A` and `::` for
  `AAAA`; other query types receive an empty `NOERROR` answer.

Where supported by the client path, responses carry an RFC 8914 Extended DNS Error
with **code 17 (`Filtered`)** so that diagnostics can distinguish filtering from
real resolution failures.

### 4.6 VPN and Split-DNS coexistence

- Filtering happens before a query is routed into a VPN, so it applies equally to
  VPN and non-VPN networks.
- VPN-internal names must not be broken. The rule set can declare network/VPN
  exceptions such as `*.ts.net` (Tailscale MagicDNS) or corporate internal
  suffixes, and allowlist rules can exempt specific names.
- Filtering can be scoped per network (`netId`) so that, for example, queries
  resolved through a specific VPN network follow separate exceptions.

## 5. Platform API & AIDL Sketch

> The following sketches are illustrative and subject to change during
> implementation. Names are proposals, not existing Android APIs.

### 5.1 Internal AIDL interface

```java
// frameworks/base or packages/modules/Connectivity (proposed)
package android.net.dnsfilter;

/** Internal interface between DnsFilterManager and ConnectivityService. */
interface IDnsFilterService {
    /** Install or replace the active rule snapshot. The fd must refer to a sealed memfd. */
    void setRules(in ParcelFileDescriptor snapshot, int responseMode);

    /** Remove all rules installed by the active filter app. */
    void clearRules();

    /** Return aggregate counters only (queries evaluated, queries blocked). */
    DnsFilterStats getStats();

    /** Whether a DNS filter is currently active. */
    boolean isFilterActive();

    /** Package name of the active filter app, or null. */
    String getActiveFilterPackage();
}
```

### 5.2 Kotlin manager API

```kotlin
package android.net.dnsfilter

class DnsFilterManager internal constructor(/* ... */) {
    /** Installs or replaces the rule set. Requires the caller to hold ROLE_DNS_FILTER. */
    fun setPolicy(policy: DnsFilterPolicy)

    /** Clears the rule set installed by this app. */
    fun clearPolicy()

    /** Returns aggregate statistics; never per-query data. */
    fun getStats(): DnsFilterStats
}

class DnsFilterPolicy private constructor(
    val exactBlocked: Set<String>,
    val suffixBlocked: Set<String>,
    val allowlist: Set<String>,
    val exemptPackages: Set<String>,
    val vpnExceptions: Set<String>,
    val responseMode: ResponseMode,
) {
    class Builder {
        fun addExactBlocked(domain: String) = apply { /* ... */ }
        fun addSuffixBlocked(domain: String) = apply { /* ... */ }
        fun addAllowlist(domain: String) = apply { /* ... */ }
        fun exemptPackage(packageName: String) = apply { /* ... */ }
        fun addVpnException(suffix: String) = apply { /* ... */ }
        fun setResponseMode(mode: ResponseMode) = apply { /* ... */ }
        fun build(): DnsFilterPolicy = TODO()
    }

    enum class ResponseMode { NXDOMAIN, NULL_ADDRESS }
}
```

Example usage in a filter app:

```kotlin
val policy = DnsFilterPolicy.Builder()
    .addSuffixBlocked("tracker.example")
    .addExactBlocked("ads.example.com")
    .addAllowlist("updates.example.com")
    .addVpnException("ts.net")
    .setResponseMode(DnsFilterPolicy.ResponseMode.NXDOMAIN)
    .build()

getSystemService(DnsFilterManager::class.java).setPolicy(policy)
```

### 5.3 Role

A new role, `RoleManager.ROLE_DNS_FILTER`, identifies the single app allowed to
install rules. The user grants the role through a system consent flow, analogous to
existing roles such as the default browser or dialer. Only one holder exists per
user profile.

## 6. Security, Permissions & SELinux Model

### 6.1 Separation of responsibilities

| Responsibility | Component |
| --- | --- |
| User consent dialog for granting `ROLE_DNS_FILTER` | `PermissionController` |
| Settings screen: active filter app, per-app exemptions, VPN exceptions, disable switch | `Settings` |
| Persistent status indicator while a filter is active | `SystemUI` |
| Role and permission checks, persistence, snapshot validation hand-off | `ConnectivityService` (`system_server`) |
| Rule compilation, matching, cache flush, responses | `DnsResolver` |
| Optional bypass guard for ports 53/853 | eBPF programs via `BpfNetMaps` |
| Mandatory access control between components | SELinux policy |

Rule storage and enforcement deliberately stay inside `system_server`,
`DnsResolver` and the kernel. Putting enforcement into an intermediate system app
would add IPC latency and attack surface.

### 6.2 Permissions

- Only the current holder of `ROLE_DNS_FILTER` may call `setRules`/`setPolicy`.
- A signature/privileged permission (proposed: `MANAGE_DNS_FILTER`) protects
  administrative operations used by `Settings` and device policy controllers.
- The consent flow must make clear that the chosen app controls which domains
  resolve on the device.

### 6.3 SELinux

- `DnsResolver` already runs in its own domain. New policy must allow only
  `system_server` to push rule snapshots to it.
- The filter app has no direct access to `DnsResolver`; it talks only to
  `ConnectivityService` through Binder.
- The persisted snapshot is stored in a location readable only by
  `system_server`.

### 6.4 Self-protection

The platform enforces a built-in protected set that rules cannot block:

- captive portal detection endpoints used by the system;
- connectivity check and other critical system service endpoints;
- endpoints required by the active filter app to update its own rule lists
  (declared by the filter app and shown to the user);
- names required for system time synchronization and similar core functions.

This prevents a buggy or malicious rule set from permanently breaking connectivity
or locking the user out of recovery.

### 6.5 Managed devices and parental controls

A new user restriction, `UserManager.DISALLOW_CONFIG_DNS_FILTER`, lets device
owners, profile owners and parental-control setups prevent the user from changing
or disabling the DNS filter configuration.

### 6.6 Privacy guarantee

The filter app never receives individual DNS queries. It can only upload rules and
read aggregate counters (for example total queries evaluated and total queries
blocked). This is a deliberate privacy improvement over TUN-based filters, which
can technically observe all traffic.

### 6.7 Visibility

While a filter is active, `SystemUI` shows a status indicator, and `Settings`
shows which app holds the role, so a filter cannot silently redirect or block DNS.

### 6.8 Note on antivirus apps

On stock Android, antivirus apps such as ESET Mobile Security have no dedicated DNS
filtering API either. For web and phishing protection they typically rely on
`VpnService` (which conflicts with other VPNs in the same way) or on
`AccessibilityService` (reading browser address bars), and on Device Admin for
uninstall protection. They therefore work around the same gap that NoTunDNS aims to
close. System apps are the right place for consent and UI, but not for rule
enforcement.

## 7. Trade-offs, Pros & Cons, and Known Bypass Boundaries

### 7.1 Pros

- Local DNS filtering and real VPNs can run at the same time.
- Works with Private DNS, because rules are evaluated before encryption.
- No TUN interface and no per-query IPC, so lower battery and latency cost.
- Per-app (UID) and per-network (`netId`) scoping is available naturally.
- Strong privacy: no live query stream reaches the filter app.
- Filtering survives filter app crashes.
- Large rule lists are feasible through file-descriptor transport and an in-memory
  trie.

### 7.2 Cons

- Requires platform changes; not usable on stock Android without a modified system.
- Mainline modules are updated independently, so the patch series needs rebasing
  and maintenance across module versions.
- Declarative rules are less flexible than live callbacks for dynamic decisions
  (for example per-query heuristics).
- Adds new privileged surface that must be carefully permissioned and reviewed.

### 7.3 Known bypass boundaries

| Bypass | Covered? | Notes |
| --- | --- | --- |
| Apps using the system resolver | Yes | Primary hook in `DnsProxyListener` |
| Private DNS (DoT/DoH) configured by the system | Yes | Evaluated before encryption |
| Direct UDP/TCP 53 to hard-coded DNS servers | Optional | Blocked by the eBPF guard when enabled |
| Direct DNS-over-TLS on TCP 853 | Optional | Blocked by the eBPF guard when enabled |
| In-app DNS-over-HTTPS over HTTPS/443 | No | Indistinguishable from normal HTTPS at the DNS layer; could at best be addressed by IP/SNI-based blocking outside this design |
| Connections to hard-coded IP literals | No | No DNS lookup takes place |
| Apps with their own DNS client using plain port 53 | Partially | Covered only when the eBPF guard is enabled |

### 7.4 Failure modes

- **Invalid snapshot:** rejected; previous rules remain active.
- **`DnsResolver` restart:** `ConnectivityService` re-applies the persisted snapshot.
- **Filter app crash:** last active rules remain in effect.
- **User disables filter:** rules are cleared and the cache is flushed.

## 8. Implementation Roadmap & PBlock Demonstration Plan

### 8.1 Milestones

1. **RFC v0.1** (this document): problem statement, design, security model and open
   questions; collect feedback from custom ROM developers.
2. **Standalone C++ `DnsFilterEngine`:** snapshot format, normalization,
   reversed-label trie, precedence rules and response generation, with GoogleTest
   unit tests and benchmarks. Buildable locally without AOSP.
3. **eBPF port 53/853 guard prototype:** small eBPF programs and a loader, tested
   locally on a rooted test device or Linux VM.
4. **AOSP patch series:** hook in `DnsProxyListener`, snapshot handling and
   persistence in `ConnectivityService`, AIDL and `DnsFilterManager`,
   `ROLE_DNS_FILTER`, `Settings` UI, `SystemUI` indicator and SELinux policy.
   Produce a bootable emulator or Cuttlefish image.
5. **PBlock demonstration:** an experimental PBlock backend that installs its
   blocklists through the NoTunDNS API instead of `VpnService`, showing PBlock and
   Tailscale running at the same time.

### 8.2 Build environment

- **Local development (WSL2):** the RFC, the standalone C++ engine and tests, the
  eBPF prototype, the API design and the patch series can be developed and tested
  locally.
- **Full AOSP / Cuttlefish builds:** a complete AOSP build officially requires far
  more RAM (64 GB) than a typical 16 GB developer machine provides, and roughly
  400 GB of disk. When the project reaches image builds, a rented cloud Linux
  machine with sufficient RAM is the practical option; the resulting images can
  then be run locally.

### 8.3 PBlock demonstration plan

[PBlock](https://github.com/Hazelsurai/PBlock) is an Android DNS filter that
currently uses a local `VpnService`. The demonstration adds an experimental backend
that, on a NoTunDNS-enabled image:

1. requests `ROLE_DNS_FILTER`;
2. converts its existing blocklists into a NoTunDNS rule snapshot;
3. installs the snapshot through `DnsFilterManager`;
4. verifies that filtering works while Tailscale is connected, and that
   Tailscale-internal names (`*.ts.net`) keep resolving through VPN exceptions.

### 8.4 Open questions

- Should rules be cleared automatically when the filter app is uninstalled, or
  retained until the user decides (for example for parental controls)?
- Should the eBPF guard be enabled by default or opt-in?
- How should per-user-profile and work-profile separation be exposed in the API?
- Which snapshot format is most suitable (custom binary format vs. an existing
  serialization format)?

## 9. Glossary of Technical Terms

| Term | Meaning |
| --- | --- |
| `VpnService` | Android API (since Android 4.0) that lets an app create a TUN-based VPN interface; only one VPN can be active per user profile. |
| TUN | Virtual network interface that delivers raw IP packets to a user-space program. |
| `DnsResolver` | Android Mainline module and daemon that performs DNS resolution on behalf of apps, including caching and Private DNS. |
| `DnsProxyListener` | Entry point inside `DnsResolver` that receives resolution requests from apps over `/dev/socket/dnsproxyd`. |
| eBPF / `BpfNetMaps` | eBPF lets sandboxed programs run in the Linux kernel; `BpfNetMaps` is Android's eBPF-based network filtering infrastructure used for per-UID rules. |
| Private DNS / DoT / DoH | Android's encrypted DNS feature; DNS-over-TLS (DoT) and DNS-over-HTTPS (DoH) encrypt DNS queries between the device and the resolver. |
| Split-DNS | Resolving some domains (for example VPN-internal names) through a different DNS path than the rest. |
| RFC 8914 | IETF standard defining Extended DNS Errors (EDE), including code 17 `Filtered`, which signals that a response was filtered. |
| AIDL / Binder | Android Interface Definition Language and the Binder IPC mechanism used for communication between Android processes. |
| `RoleManager` | Android system service that manages roles, i.e. sets of privileges granted to one user-chosen app, such as the default browser. |
| SELinux | Mandatory access control system used by Android to restrict what each process may access. |
| Cuttlefish | Configurable Android virtual device used to run and test AOSP builds without physical hardware. |
