# Supported firewalls

Last updated: 30 Dec 2026.

This page lists the firewalls the relay can read, the log format it expects from each, and how it decides whether a connection is inbound, outbound or local. By default only inbound connections are uploaded (see [raw uploads](raw-uploads.md) for what is dropped and why).

Firewalls marked † are supported by a pattern but have not yet been checked against real firewall logs.

- [Log formats](#log-formats)
- [How direction is decided](#how-direction-is-decided)
- [Detection by firewall](#detection-by-firewall)

---

## Log formats

The relay matches each syslog line to one firewall type by its content, not by the port or sender. Only the formats below are read: a line in another format from the same vendor (for example CEF output from a vendor not listed as CEF here) is not matched and is not uploaded. Management, system and proxy messages that carry no traffic are recognised and ignored.

| Firewall | Log format read | Notes |
|---|---|---|
| Barracuda CloudGen Firewall | Key-value (`srcIP=`), plain-text firewall activity, and IPS threat events | Three formats, one for each Barracuda log style. Load balancer, proxy and similar activity types are ignored |
| Check Point | Key-value (`key: "value"`) | CEF output is not read. System daemon messages are ignored |
| Cisco ASA (also FWSM and PIX) | Cisco syslog messages (`%ASA-`, `%FWSM-`, `%PIX-`) | Connections are taken from Built messages. Outbound ICMP Built messages are ignored; inbound ICMP Built messages are still uploaded. Teardowns (302014, 302016, 302021), authentication, VPN and similar message IDs are ignored |
| Cisco Firepower / FTD | Structured connection events (`key: value`, with `AccessControlRuleAction`) | The end event (430003) is uploaded; the begin event (430002) is ignored, except for blocked connections, which Firepower logs only at begin |
| Cisco Firepower / FTD, ASA-style † | `%FTD-` messages in the ASA message format | Connections are taken from Built messages. Teardowns (302014, 302016, 302021) and outbound ICMP Built messages are ignored for both `%FTD-` and `%NGIPS-`; inbound ICMP Built messages are still uploaded for `%FTD-`. Other `%NGIPS-` messages match the pattern but are not parsed |
| Cisco Meraki MX | Text flow lines (`src=`, `dst=`, `protocol=`) | One line per flow |
| DrayTek Vigor | Text `[FILTER]` lines | UDP syslog only |
| ExaCube FarOS | Linux netfilter text (`SRC=`, `DST=`) | |
| Fortinet FortiGate | Key-value with quoted values, including lines forwarded by FortiAnalyzer | Traffic logs. Security events that describe members' own outbound activity are ignored |
| MikroTik RouterOS | Text firewall log lines (`firewall,info … connection-state:`) | |
| Palo Alto PAN-OS | CSV traffic and threat logs, and CEF | The only vendor whose CEF output is read |
| Netgate pfSense | CSV (`filterlog`) | |
| Smoothwall | Linux netfilter text (kernel firewall chains †), and Firewall JSON | |
| SonicWall † | Key-value (`id=`, `sn=`, `fw=`) | "Connection Opened" (98) and "Connection Closed" (537) lines are treated as allowed when the device reports `fw_action="NA"`. A recognised action always takes precedence |
| Sophos UTM | Key-value (packet filter and IPS) | |
| Sophos XG / XGS | Key-value (`log_type=`) | |
| Ubiquiti UniFi | Linux netfilter text with the UniFi rule chain names | CEF management messages and system noise are ignored |
| Untangle | JSON events (ETM) | |
| WatchGuard Firebox | Key-value text (`msg_id="3000-…"`) | Proxy and system messages are ignored |
| WatchGuard Dimension † | Text | |
| Zyxel USG FLEX | Key-value with quoted values | |

---

## How direction is decided

Every parsed event gets a direction: inbound, outbound or local, or none when the relay cannot tell. The relay tries these layers in order and the first that can decide wins. The number is the `layer` tag on the `pipeline.direction.decisions` metric (the uploaded `DirectionSource` is shown in brackets).

| Layer | Name | How it decides |
|---|---|---|
| 0 | Local network (`LocalNetwork`) | Both addresses are local, or an address can never be routed. Local means the private ranges, `100.64.0.0/10`, link-local, IPv6 unique local and anything in `AdditionalLocalSubnet`. The event is local and never uploaded, whatever the firewall says |
| 1 | Stated (`Stated`) | The firewall's own log says which way the traffic went, for example an interface role, a rule chain name or a direction field. Stated inbound from a local source to a public destination is ignored and falls through to the address test; all other stated directions are retained unless layer 0 decides. Firewalls that state it: Barracuda CloudGen, Check Point, Cisco ASA and Firepower ASA-style † (Built messages only), Fortinet FortiGate, MikroTik RouterOS, Smoothwall (kernel log) † and Ubiquiti UniFi. All others leave the direction to layers 2 and 4. The exact markers are in [Detection by firewall](#detection-by-firewall) |
| 2 | Learned WAN (`LearnedWan`) | On events between two public addresses (common where the firewall logs after NAT), the relay uses the firewall's own public (WAN) addresses. A source that is a WAN of this firewall means outbound; a destination that is one means inbound. See below for how WANs are learned |
| 4 | Address test (`AddressTest`) | Local source to public destination is outbound; public source to local destination is inbound. Anything else has no direction and is uploaded as it is |

**Local-source exception (all vendors):** a stated inbound connection from a local source to a public destination becomes `Outbound` with `DirectionSource: AddressTest`, and is uploaded only when `UploadOutboundData` is enabled. Cisco ASA and Firepower can log `Built inbound` for such outbound connections. This deliberately also classes genuine inbound traffic from CGNAT (`100.64.0.0/10`), IPv6 local or configured local ranges to a public address as outbound. Public-to-local and public-to-public stated directions are unchanged.

### How WAN addresses are learned

The relay learns each firewall's WAN addresses separately, from its own traffic:

- **Peer counting:** an address that talks to many different public hosts over 24 hours is the firewall's own. It is learned once it reaches 15% of the busiest address's peers (never fewer than 10) or 50 peers, whichever is lower, so a quiet backup link is learned as well as the main one. Hosts that are already learned WANs do not count, so a scanner sweeping your address block is not learned.
- **Translated source:** where the firewall logs the source address after NAT, a public translated source on an event from a local address is a WAN straight away.
- **Retention:** a WAN is forgotten 90 days after it was last seen. IPv6 WANs are learned as /64 prefixes. Learned WANs are saved across restarts.
- **Settings:** `AdditionalWanAddresses` lists WANs the relay cannot learn. `AdditionalLocalSubnet` stops addresses in a range from being learned as WANs, which matters if your internal hosts use public addresses with no NAT. Both are described in the [README](../README.md#commonly-changed).

A learned WAN is logged when it is first seen.

### Replies

Inbound events that are only the answer to a connection from inside your network are not uploaded. The relay recognises a reply in one of three ways, depending on what the firewall logs:

| Method | How it works |
|---|---|
| TCP flags | The firewall logs TCP flags. A connection start (SYN without ACK) is never a reply; any other flags (ACK, FIN, RST and so on) are a reply. Applies whichever layer decided the direction |
| Session logging | The firewall logs one line per whole session, with the source as the initiator, so a line without flags is a connection start and is never treated as a reply |
| Port pattern | Neither of the above. When the relay worked out the direction itself (layers 2 and 4, not stated), traffic from a well-known service port (25, 53, 80, 110, 123, 143, 443, 465, 587, 853, 993, 8080 or 8443) to a port of 32768 or above is treated as a reply. This can hide a real attack sent from those source ports to such a port, so it is the weakest method |

Replies are counted in `ReplyPacketEvents` in the upload metadata and are uploaded only in [raw mode](raw-uploads.md).

---

## Detection by firewall

Every firewall also uses the local network check (layer 0), learned WANs from peer counting (layer 2) and the address test (layer 4). The table shows what each firewall adds.

| Firewall | Stated direction (layer 1) | Translated source (layer 2, learns a WAN at once) | Reply detection |
|---|---|---|---|
| Barracuda CloudGen | `type=LOUT` is outbound | `srcNAT` | Session logging |
| Check Point | `conn_direction`: `Incoming` inbound, `Outgoing` outbound | `xlatesrc` | Session logging (its `flags` field is not TCP flags) |
| Cisco ASA | `Built inbound` and `Built outbound` connection messages (302013 and 302015) state the direction; denies do not. Teardowns (302014, 302016, 302021) and outbound ICMP Built messages (302020) are ignored; inbound ICMP Built messages are still uploaded | None | Session logging on Built messages; port pattern on the rest |
| Cisco Firepower / FTD | None | `NAT_InitiatorIP` | Session logging |
| Cisco Firepower / FTD, ASA-style † | As Cisco ASA: connections come from Built messages; teardowns (302014, 302016, 302021) and outbound ICMP Built messages are ignored; inbound ICMP Built messages are still uploaded for `%FTD-` | None | Session logging on Built messages; port pattern on the rest |
| Cisco Meraki MX | None | `translated_src_ip` | Session logging |
| DrayTek Vigor | None | None | TCP flags |
| ExaCube FarOS | None | None | TCP flags |
| Fortinet FortiGate | `srcintf` `root` outbound; `srcintfrole` `wan` inbound; `dstintfrole` `wan` outbound; `subtype` `anomaly` or `ips` inbound (checked last, so the interface roles win) | `transip` (only when the firewall logs `trandisp=snat`) | Session logging |
| MikroTik RouterOS | `output` chain is outbound | None | TCP flags |
| Palo Alto PAN-OS | None | None | Session logging (traffic logs carry no TCP flags) |
| Netgate pfSense | None | None | TCP flags |
| Smoothwall (kernel †) | `*_OUTPUT` chains are outbound | None | Port pattern |
| Smoothwall Firewall JSON | None | None | Port pattern |
| SonicWall † | None | None | Port pattern |
| Sophos UTM | None | None | TCP flags |
| Sophos XG / XGS | None | `src_trans_ip` | Session logging |
| Ubiquiti UniFi | `[WAN_IN-` and `[WAN_LOCAL-` inbound; `[WAN_OUT-` outbound | None | TCP flags |
| Untangle | None | `SClientAddr` | Session logging |
| WatchGuard Firebox | None | None | TCP flags (the `3000-0151` session lines count as connection starts) |
| WatchGuard Dimension † | None | None | Port pattern |
| Zyxel USG FLEX | None | `sourceTranslatedAddress` | Session logging |

Where the stated direction says "None", the firewall's logs carry no field the relay can rely on, and layers 2 and 4 decide. The relay does not use admin-named zones or interfaces, because their names are not the same at every site.

### How each firewall is identified

Each firewall is identified separately, so several firewalls behind one collector are uploaded and shown apart. The relay uses, in order: a serial number or name the firewall puts in its own logs, then the host name in the syslog header (unless it is an address, `localhost`, a severity word or a default name), then the sender's address. This applies to every line the firewall sends, including the ones the relay ignores, so a device's other log lines appear under the same device. A different device sending from the same address, such as an access point, shows separately.

| Identified by | Firewalls |
|---|---|
| Serial or name in the log | Check Point (address; name from the gateway's certificate name), Cisco Firepower / FTD, Fortinet FortiGate, Cisco Meraki MX (the dashboard name, which is also the name shown), Palo Alto PAN-OS (serial; name from the device name field of traffic logs), DrayTek Vigor (the router name in the header, also shown as the name), Sophos XG / XGS, WatchGuard Firebox, Zyxel USG FLEX |
| Syslog header host | Barracuda CloudGen, ExaCube FarOS, Smoothwall Firewall JSON, Ubiquiti UniFi, Untangle, Netgate pfSense (when the line carries one), Sophos UTM (the host after its own timestamp format) |
| Sender address | MikroTik RouterOS, and any line where the header host is not usable |
