# 🔀 Localhost, 127.0.0.1 & 0.0.0.0 — Loopback vs. The Unspecified Address

<!-- networking-navigation -->
[Networking Hub](../Networking/README.md) · [Parent Section](README.md)
<!-- /networking-navigation -->

_Last reviewed: 2026-12-26_

**⚡ Jump to:** [Troubleshooting](#-troubleshooting) · [Hardening Checklist](#️-hardening-checklist)

**Prerequisites:** [IPv4 & ICMP](./Network-CLI/protocols/ipv4-icmp.md) for addressing and [TCP & UDP](./Network-CLI/protocols/tcp-udp.md) for ports and sockets.

**Evidence status:** checked against the RFCs, the IANA registry and the vendor documentation cited below; the commands were not executed on Linux, Windows or macOS hosts for this page. Operating-system behavior differs by version, so confirm it on the system in front of you.

## 🎯 Purpose

Explain what `127.0.0.1`, `localhost` and `0.0.0.0` each mean, why they are not interchangeable, and how the choice between them decides whether a service is reachable from the network.

## 📋 When To Use

- A service works on the machine itself but not from another device, or the reverse.
- A scan, `ss` or `netstat` shows a port listening on `0.0.0.0` and you need to know whether that is exposure.
- You are choosing a bind address for a database, dashboard, container or development server.
- For packet layouts and filters, use the [Protocol Library](./Network-CLI/protocols/README.md) instead.

<a id="the-short-answer"></a>
## ❓ The Short Answer

| | `127.0.0.1` | `0.0.0.0` |
|---|---|---|
| Name | Loopback address | Unspecified address ("any" / "no particular address") |
| Is it a real destination? | Yes: this same host, through the loopback interface | No: it is a placeholder, not a host |
| Reserved block | `127.0.0.0/8` | `0.0.0.0/8` (`0.0.0.0/32` is "this host on this network") |
| As a **listen** address | Accept connections from this host only | Accept connections on **every** IPv4 address the host has |
| As a **destination** | Always this host | Invalid by the standards; what happens depends on the OS |
| On the wire | Must never appear outside the host | Only as a source address while a host has no address yet |
| IPv6 equivalent | `::1` | `::` |

The one-line version: `127.0.0.1` means **"me, and only me"**; `0.0.0.0` means **"any of my addresses"** when listening and **"no address"** everywhere else.

<a id="127001--the-loopback-address"></a>
## 🌐 127.0.0.1 — The Loopback Address

Traffic sent to `127.0.0.1` never reaches a network card. The operating system hands it straight back to itself through a virtual loopback interface (`lo` on Linux, `lo0` on macOS and BSD, "Loopback Pseudo-Interface" on Windows).

- **The whole `127.0.0.0/8` block is loopback**, not just one address. [RFC 1122 section 3.2.1.3](https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.3) says these addresses must not appear outside a host, and the [IANA special-purpose registry](https://www.iana.org/assignments/iana-ipv4-special-registry/) marks the block as not forwardable.
- **Linux answers on all of `127.0.0.0/8`** out of the box, which is why `systemd-resolved` can sit on `127.0.0.53`. **macOS and the BSDs configure only `127.0.0.1`**; another address such as `127.0.0.2` needs an alias first (`sudo ifconfig lo0 alias 127.0.0.2 up`).
- **`localhost` is a name, not an address.** It normally resolves to `127.0.0.1` and `::1` from the hosts file or the resolver itself ([RFC 6761 section 6.3](https://www.rfc-editor.org/rfc/rfc6761#section-6.3)). Which one a client tries first is up to the client, which matters in the [dual-stack cases](#ipv6--dual-stack-gotchas) below.

<a id="0000--the-unspecified-address"></a>
## 🌐 0.0.0.0 — The Unspecified Address

`0.0.0.0` has no single meaning. Read it by where it appears:

| Where You See It | What It Means |
|---|---|
| Listen / bind address (`0.0.0.0:8080`) | The wildcard `INADDR_ANY`: accept on every IPv4 address on every interface, loopback included |
| Destination of a connection (`curl http://0.0.0.0:8080`) | Not a valid destination. Linux and macOS deliver it to the local host anyway; Windows refuses it. See [Connecting To 0.0.0.0](#connecting-to-0000) |
| Source address in a packet | "I do not have an address yet", as in a DHCP DISCOVER ([RFC 2131](https://www.rfc-editor.org/rfc/rfc2131); see the [DHCP page](./Network-CLI/protocols/dhcp.md)) |
| Routing table (`0.0.0.0/0`) | The default route: matches every IPv4 destination. The `/0` is what makes it "everything" |
| Firewall or ACL rule (`0.0.0.0/0`) | Any IPv4 source or destination |
| Gateway column in Linux `route -n` (`0.0.0.0`) | No gateway: the destination is directly connected |
| DNS answer or hosts entry (`0.0.0.0 ads.example`) | A sinkhole: the name resolves to nothing useful, so the connection fails |

<a id="what-a-listen-address-controls"></a>
## 🛡️ What A Listen Address Controls

A listening socket only receives connections addressed to the address it is bound to. That single setting is the difference between a private service and an exposed one.

```text
                         Host  (LAN 192.168.1.50, VPN 10.8.0.2)
                        ┌─────────────────────────────────────────┐
 another device ──────► │ 192.168.1.50:8080                       │
                        │   bound 127.0.0.1:8080     → refused    │
                        │   bound 192.168.1.50:8080  → accepted   │
                        │   bound 0.0.0.0:8080       → accepted   │
                        │                                         │
 local process ───────► │ 127.0.0.1:8080                          │
                        │   bound 127.0.0.1:8080     → accepted   │
                        │   bound 192.168.1.50:8080  → refused    │
                        │   bound 0.0.0.0:8080       → accepted   │
                        └─────────────────────────────────────────┘
```

| Bound To | Reachable From |
|---|---|
| `127.0.0.1` | Processes on the same host only |
| A specific address (`192.168.1.50`) | Anything that can route to that one address; not `127.0.0.1`, not the VPN address |
| `0.0.0.0` | Every network the host is attached to: LAN, Wi-Fi, VPN, container bridges and any public address |

> [!WARNING]
> `0.0.0.0` follows the host. A laptop service bound to `0.0.0.0` is offered to the office LAN, then the coffee-shop Wi-Fi, then the VPN. The host firewall is the only thing left between that port and each new network.

<a id="connecting-to-0000"></a>
## 🌐 Connecting To 0.0.0.0

Tools print `Listening on http://0.0.0.0:3000` to describe the bind address. It is not the URL to open.

| Client OS | `connect()` to `0.0.0.0` |
|---|---|
| Linux, macOS | Treated as the local host, so it usually works |
| Windows | Fails with `WSAEADDRNOTAVAIL` (error 10049); [Winsock documents the all-zero address as invalid for `connect`](https://learn.microsoft.com/windows/win32/api/winsock2/nf-winsock2-connect) |

Use `127.0.0.1` or `localhost` from the same machine and the host's real address from another one. Scripts and documentation that hard-code `0.0.0.0` as a destination break on Windows and, as the next section shows, lean on behavior browsers now block.

<a id="check-what-is-listening"></a>
## ❓ Check What Is Listening

```bash
# Linux: TCP listeners with owning process (add -u for UDP)
sudo ss -tlnp
```

```powershell
# Windows: TCP listeners, then map the PID to a process
Get-NetTCPConnection -State Listen | Sort-Object LocalPort |
    Select-Object LocalAddress, LocalPort, OwningProcess
Get-Process -Id <PID>

# Classic equivalent (PID in the last column)
netstat -ano | findstr LISTENING
```

```bash
# macOS: TCP listeners without name or port lookups
sudo lsof -nP -iTCP -sTCP:LISTEN
```

| Local Address Shown | Read It As |
|---|---|
| `127.0.0.1:5432`, `[::1]:5432` | Loopback only |
| `0.0.0.0:5432` | All IPv4 addresses |
| `[::]:5432`, `:::5432` | All IPv6 addresses, and on Linux usually IPv4 as well |
| `*:5432` | All addresses (wildcard) |
| `192.168.1.50:5432` | That one address only |

A local listing shows what is bound, not what a firewall lets through. Confirm real exposure from a second machine, for example with an authorized [Nmap](./nmap-guide.md) scan of the host's network address.

<a id="security-implications"></a>
## 🛡️ Security Implications

### Binding To 0.0.0.0 Is A Deliberate Exposure Decision

Many tools pick the wildcard by default or suggest it as the quick fix for "I can't reach it from my other machine".

| Software | Default | Local-Only Setting |
|---|---|---|
| Docker published ports (`-p 8080:80`) | All host addresses, `0.0.0.0` and `[::]` | `-p 127.0.0.1:8080:80` (add `-p '[::1]:8080:80'` for IPv6), or set `"ip"` in `daemon.json` for the default bridge |
| PostgreSQL | `listen_addresses = 'localhost'` | Already loopback; `'*'` or `0.0.0.0` opens it |
| Redis (stock `redis.conf`) | `bind 127.0.0.1 -::1` with protected mode on | Already loopback; keep `protected-mode yes` and set a password before widening |
| Ollama | `127.0.0.1:11434` | Already loopback; `OLLAMA_HOST=0.0.0.0` exposes an API with no authentication |

Two Docker details catch people out:

- Docker writes its own packet-filter rules, and traffic to a published port is diverted before `ufw` rules are evaluated. A `ufw deny` does not close a port Docker published on `0.0.0.0`. See [Docker's packet filtering and firewalls page](https://docs.docker.com/network/packet-filtering-firewalls/).
- Before Docker Engine 28.0.0, a port published to `127.0.0.1` could still be reached by other hosts on the same layer 2 segment ([port publishing documentation](https://docs.docker.com/engine/network/port-publishing/)). Keep the engine current.

### Loopback Is Not Authentication

Binding to `127.0.0.1` keeps other machines out. It does not make every caller trusted.

- **Any local process or user** on the host can connect, including malware and other tenants on a shared system.
- **Browsers** run remote code that can aim requests at local ports (next subsection).
- **Server-side request forgery (SSRF)** turns a vulnerable web application into a local caller of its own loopback services.
- **Forwarders** such as SSH tunnels, reverse proxies and `socat` relays re-publish a loopback port to wherever they listen.
- **Kernel settings can remove the boundary.** Linux drops packets for `127.0.0.0/8` arriving from the network unless `route_localnet` is enabled; kube-proxy enabled it, which let adjacent hosts reach services bound to `127.0.0.1` on a node ([CVE-2020-8558](https://nvd.nist.gov/vuln/detail/CVE-2020-8558)).

Put authentication on local administrative and API services anyway.

### 0.0.0.0 Day & Browsers

In August 2024 Oligo Security [disclosed "0.0.0.0 Day"](https://www.oligo.security/blog/0-0-0-0-day-exploiting-localhost-apis-from-the-browser): a public web page could send requests to `http://0.0.0.0:<port>` and reach services listening on the visitor's own machine, sidestepping browser protections written for `127.0.0.1` and `localhost`. It affected Chromium, Firefox and Safari on macOS and Linux; Windows was not affected.

| Browser | Response |
|---|---|
| Chrome / Chromium | Blocks `0.0.0.0` as a target, rolled out from Chrome 128 through 133. Chrome 142 added a [Local Network Access permission prompt](https://developer.chrome.com/blog/local-network-access) before a public site may reach local-network or loopback addresses |
| Safari / WebKit | Blocks `0.0.0.0`; the change shipped with iOS 18 and macOS Sequoia 15 |
| Firefox | Blocks `0.0.0.0` (Mozilla bug 1889130, first in Nightly 131) and has been adding its own local network access prompts |

Browser fixes help users who update. A local service should still validate the `Host` header against DNS rebinding, require authorization and use CSRF tokens on state-changing requests.

### Loopback Filters Miss More Than One Address

A filter that blocks the literal string `127.0.0.1` leaves many spellings of "this host" open. When validating a destination for SSRF defense, parse the address, resolve any name, and compare the result against whole ranges.

| Also Reaches The Local Host | Why |
|---|---|
| `0.0.0.0` | Local host on Linux and macOS |
| `127.0.0.2` to `127.255.255.254` | The rest of `127.0.0.0/8` |
| `127.1`, `2130706433`, `0x7f.0.0.1`, `017700000001` | Short, decimal, hex and octal forms accepted by classic address parsers |
| `[::1]`, `[::ffff:127.0.0.1]` | IPv6 loopback and IPv4-mapped loopback |
| `localhost`, names under `.localhost`, any public name with an A record of `127.0.0.1` | Names resolve after a string check has already passed |

See the [OWASP SSRF Prevention Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html) and the repository's [OWASP Top 10 guide](../WebAppSecurity/owasp-top-10.md).

<a id="ipv6--dual-stack-gotchas"></a>
## 🚫 IPv6 & Dual-Stack Gotchas

| IPv4 | IPv6 | Meaning |
|---|---|---|
| `127.0.0.1` | `::1` | Loopback ([RFC 4291 section 2.5.3](https://www.rfc-editor.org/rfc/rfc4291#section-2.5.3)) |
| `0.0.0.0` | `::` | Unspecified ([RFC 4291 section 2.5.2](https://www.rfc-editor.org/rfc/rfc4291#section-2.5.2)) |
| `0.0.0.0/0` | `::/0` | Default route |

- **`localhost` refused, `127.0.0.1` works.** The client tried `::1` first and the service listens on IPv4 loopback only (or the reverse). Bind both, or point the client at the literal address the service uses.
- **`[::]` may or may not include IPv4.** On Linux an IPv6 wildcard socket also accepts IPv4 unless `IPV6_V6ONLY` is set; the default comes from `net.ipv6.bindv6only`, normally `0`. On Windows `IPV6_V6ONLY` is on by default, so `[::]` is IPv6 only unless the application turns it off.
- **A service restricted on IPv4 can still be open on IPv6.** Check both families in the listener output and in the firewall.

<a id="hosts-files--dns-sinkholes"></a>
## 🌐 Hosts Files & DNS Sinkholes

Block lists map unwanted names to either address, and the choice has side effects.

| Sinkhole Target | Effect |
|---|---|
| `0.0.0.0` | The connection fails immediately. Pi-hole's default [NULL blocking mode](https://docs.pi-hole.net/ftldns/blockingmode/) answers with `0.0.0.0` and `::` |
| `127.0.0.1` | The request goes to whatever is listening on the local machine, which adds delay and hands blocked hostnames to a local web server if one is running |

Prefer `0.0.0.0` for blocking. Related: [DNS Hijacking & Secure DNS](./dns-hijacking-secure-dns.md).

<a id="troubleshooting"></a>
## 🩹 Troubleshooting

| Symptom | Likely Cause | Fix |
|---|---|---|
| Works at `127.0.0.1`, refused from another device | Bound to loopback | Bind to the specific LAN address (preferred) or `0.0.0.0`, then allow the port in the host firewall |
| Listens on `0.0.0.0`, still unreachable remotely | Host or network firewall, client isolation, wrong VLAN | Test from the same subnet; see the [connectivity playbook](./Network-CLI/troubleshooting/connectivity.md) |
| `http://0.0.0.0:3000` fails in the browser or on Windows | `0.0.0.0` used as a destination | Open `http://127.0.0.1:3000` or `http://localhost:3000` |
| `localhost` refused, `127.0.0.1` works | Name resolved to `::1`, service is IPv4 only | Bind `::1` as well or use the literal address |
| App inside a container cannot reach a service on the host at `127.0.0.1` | Each container has its own loopback | Use the container platform's host address, or share a network |
| Port is reachable from the internet despite `ufw` | Docker published it on `0.0.0.0` | Republish on `127.0.0.1` or a specific address |
| Scanner reports a port you thought was local | Wildcard bind, or IPv6 wildcard | Re-check with the commands above for both address families |

<a id="hardening-checklist"></a>
## ☑️ Hardening Checklist

- [ ] Bind to `127.0.0.1` and `::1` unless another machine must connect.
- [ ] When remote access is needed, bind to one specific address before reaching for `0.0.0.0`.
- [ ] Treat every `0.0.0.0` or `[::]` listener as exposed and cover it with a host firewall rule and authentication.
- [ ] Publish container ports with an explicit host address.
- [ ] Reach loopback-only admin interfaces through an SSH tunnel or VPN, not a wider bind.
- [ ] Authenticate local APIs; do not rely on loopback as the only control.
- [ ] Review listeners after installs and upgrades, and verify from a second host.
- [ ] Validate request destinations against full ranges, not address strings.

<a id="references"></a>
## 📚 References

- [RFC 1122: Requirements for Internet Hosts, section 3.2.1.3](https://www.rfc-editor.org/rfc/rfc1122#section-3.2.1.3)
- [RFC 6890: Special-Purpose IP Address Registries](https://www.rfc-editor.org/rfc/rfc6890) and the [IANA IPv4 Special-Purpose Address Space registry](https://www.iana.org/assignments/iana-ipv4-special-registry/)
- [RFC 4291: IPv6 Addressing Architecture](https://www.rfc-editor.org/rfc/rfc4291) and [RFC 6761: Special-Use Domain Names](https://www.rfc-editor.org/rfc/rfc6761)
- [Microsoft: Winsock `connect`](https://learn.microsoft.com/windows/win32/api/winsock2/nf-winsock2-connect), [Dual-stack sockets](https://learn.microsoft.com/en-ie/Windows/Win32/winsock/dual-stack-sockets) and [Get-NetTCPConnection](https://learn.microsoft.com/en-us/powershell/module/nettcpip/get-nettcpconnection)
- [Linux man-pages: IPV6_V6ONLY](https://man7.org/linux/man-pages/man2/IPV6_V6ONLY.2const.html)
- [Docker: Port publishing and mapping](https://docs.docker.com/engine/network/port-publishing/)
- [PostgreSQL: Connection settings](https://www.postgresql.org/docs/current/interactive/runtime-config-connection.html) and [Ollama FAQ](https://docs.ollama.com/faq)
- [Oligo Security: 0.0.0.0 Day](https://www.oligo.security/blog/0-0-0-0-day-exploiting-localhost-apis-from-the-browser) and [Chrome: Local Network Access](https://developer.chrome.com/blog/local-network-access)
- [Kubernetes security advisory for CVE-2020-8558](https://groups.google.com/g/kubernetes-security-announce/c/B1VegbBDMTE)

<a id="see-also"></a>
## 📎 See Also

- [Linux networking commands](./Network-CLI/linux-networking.md) and [Windows networking commands](./Network-CLI/windows-networking.md)
- [Network Segmentation, DMZ, ACLs & VLANs](./network-segmentation-dmz-acl-vlan.md)
- [Docker CLI operations reference](../ContainerSecurity/docker-cli-operations-reference.md)
- [Hardening](../Hardening/README.md)
- [Glossary](../GLOSSARY.md)

---

<!-- guide-footer -->
[Section Index](./README.md) | [Master Index](../README.md) | [Start Here](../START_HERE.md) | [Documentation Index](../DOCUMENTATION_INDEX.md) | [Legal Notice](../LEGAL.md)
<!-- /guide-footer -->
