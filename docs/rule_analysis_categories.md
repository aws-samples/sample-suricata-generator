# Rule Analysis Categories

This is the reference for every finding the Rule Group Analysis can produce. The
analyzer describes each finding on two independent axes:

- **Category** — *what kind* of problem it is (for example, Rule Shadowing or
  Protocol Layering). The Category is the grouping axis: it never changes based
  on how urgent a particular instance is.
- **Severity** — *how much it matters* for this specific instance:
  - 🚨 **Critical** — the rule (or rule pair) will not behave as written; fix
    before deploying.
  - ⚠️ **Warning** — likely a mistake or a correctness/security gap; review it.
  - ℹ️ **Informational** — not an error, but worth knowing; often a redundancy or
    a no-op.

One Category can emit more than one Severity. "Rule Shadowing," for example,
reports Critical, Warning, or Informational depending on how completely one rule
hides another. The table below lists, for each Category, the Severities it can
produce and what it detects, with a small generic example.

The labels in the **Category** column match exactly what you see in the report
window's *Category* column.

## Categories

| Category | Possible severities | What it detects |
|---|---|---|
| **Rule Shadowing** | 🚨 Critical · ⚠️ Warning · ℹ️ Informational | An earlier rule fully or partially hides a later one, so the later rule never (or rarely) matches. Critical when an earlier `pass`, `drop` or `reject` decides traffic a later rule with a different action was meant to handle; Warning when an earlier `pass` stops a later `alert` from logging; Informational for a redundant rule with the same action, or for an `alert` below a `drop`/`reject` (the alert still logs while the drop blocks the traffic, so the connection is logged by both rules). Options that don't change what a rule matches (`alert`, `classtype`, `metadata`, spacing) are ignored when comparing two rules. A later rule's `flowbits` never protect it, because they only narrow what it matches; an earlier rule's `flowbits:set`/`unset`/`toggle` don't stop it from matching, while its `flowbits:isset`/`isnotset` are conditions, so the pair is not reported (except an `isnotset` on a flowbit no analyzed rule sets, which is always true). Example: a broad `pass tls any -> any any` above a specific `pass tls ... ($HOME_NET)` for `example.com` — the specific rule never runs. |
| **Protocol Layering** | ⚠️ Warning · ℹ️ Informational | Rules of different SIG types (IP-only, packet, application-layer) interact in a way the file order alone does not show. `tcp`, `udp` and `ip` rules are compared with the application protocols they carry (`tls`, `http`, `ssh`, `smtp`, `dns`, `ntp`, ...), and port lists, ranges and variables are read, so rules on different ports are not paired. Every packet is checked against the rules in file order, but on TCP an IP-only rule acts on a connection's first packet (the SYN), before an application-layer rule ever sees application data, whatever their line order. Between an IP-only rule and a packet rule that both match a connection's first packet, the rule earlier in the file wins. The same is true for an IP-only `udp` or `ip` rule and a `dns` (or other UDP) application rule, because they meet on the first packet, the query. A `geoip` drop with a positive country list (for example `geoip:dst,CN`) is not reported, because blocking that country's traffic is its purpose, unless the other rule is limited to the same countries; a `geoip` drop is not reported against another `drop` or `reject` either. A `tcp` drop or reject without `established`, or a `geoip` drop with no flow keyword or with a flow option that has no `established` (for example `flow:to_server`), acts on the connection's handshake, so no application-layer rule (and no rule that needs an established connection) can match the connection; `flowbits:isnotset` (or `set`/`unset`) on such a rule doesn't change this, because no flowbit is set yet on a connection's first packets. A packet-level `pass` (for example `flow:to_server`) above an application-layer `drop` covers the packet that carries the application data, so the drop never acts on that traffic: Warning when the pass matches all of the drop's traffic, Informational when the drop still applies to other traffic. Warning when the interaction changes the outcome; Informational when it is only a note, such as a rule that affects only part of the other rule's traffic: other ports (a handshake drop on port 25 with an `ssh` pass on any port), or one transport (a `dns` rule matches DNS over UDP and TCP, so a `tcp` drop affects only DNS over TCP). The finding names the affected traffic. Example: an IP-only `pass` for a CIDR and an application-layer `drop dns` for `sub.example.com` whose networks overlap. |
| **Sticky Buffer Ordering** | ⚠️ Warning | A content keyword appears before the sticky buffer it depends on (for example `content` before `tls.sni`), so the content has no buffer context and may not match as intended. Example: `content:"example.com"; tls.sni;` — the `tls.sni` must come first. |
| **UDP flow:established** | ⚠️ Warning | A UDP or ICMP rule uses `flow:established` with a `drop`/`reject` action. These flows are only "established" after bidirectional traffic, so the first packet (such as a DNS query or echo request) is never blocked — a security gap. Rules for the replies (`to_client` or `from_server`) are not reported, because the replies are established and are dropped as written. Example: `drop udp any any -> any 53 (flow:established; ...)`. |
| **Protocol/Keyword Mismatch** | ⚠️ Warning · ℹ️ Informational | A rule's protocol is incompatible with (Warning) or less specific than (Informational) an application-layer keyword it uses. Example (Warning): a `udp` rule using `http.host`; (Informational): a `tcp` rule using `tls.sni` where protocol `tls` would be clearer. |
| **Port/Protocol Mismatch** | ℹ️ Informational | A protocol appears on an unusual or unexpected port, which may indicate a configuration slip. Example: `tls` traffic scoped to port `80` instead of `443`. |
| **Contradictory Flow** | ⚠️ Warning | A single rule combines mutually exclusive flow keywords, so it never matches. Example: `flow:to_server,to_client` (can't be both directions) or `flow:established,not_established`. Also a TCP application-protocol rule (`tls`, `http`, `ssh`, ...) with `flow:not_established`: AWS Network Firewall identifies the protocol only from the first data packet, which is already established. |
| **Packet/Flow Action** | ⚠️ Warning · ℹ️ Informational | A packet-level `drop`/`reject` placed before an application-layer `pass` that matches the same traffic. The earlier drop acts on the connection's packets before the pass can match, so the traffic is blocked; placing the pass first lets it through. Informational when the drop matches only part of the pass's traffic (other ports, or one transport), naming that traffic. A drop for all countries except a few (`geoip:any,!CA,!US; flow:established,to_server`) is reported too, because it blocks the pass's traffic to every other country. Example: `drop tcp ... (flow:established,to_server;)` above `pass tls ... (tls.sni; ...)`. A drop without `established` is reported under Protocol Layering instead, because it drops the handshake whatever the order. |
| **Asymmetric Flow** | ⚠️ Warning | Rules allow one direction of a conversation but block the other. The finding says what happens to the connection: a drop of the replies has no effect after an application-layer pass on the client's data, a drop without `established` blocks the server's SYN-ACK, the greeting of an SSH, SMTP, FTP, IMAP or POP3 server is dropped, a packet-level pass lets the responses be dropped, the client's packets are dropped, a drop of an SMTP, FTP, IMAP or POP3 client's packets has no effect after a pass on the server's greeting (the client waits for it), or, for SSH, the result depends on packet timing. Also a packet pass without a flow keyword (for example `itype:8` or `flags:S`) whose replies another rule drops. Example: `pass tcp ... flow:established,to_server` with a `drop ... flow:established,to_client` on the same pair. |
| **Reject-on-IP** | 🚨 Critical | A `reject` action is used on an `ip` protocol rule, which AWS Network Firewall does not support. Example: `reject ip $HOME_NET any -> any any`. |
| **Reject-on-QUIC** | 🚨 Critical | A `reject` action is used on a `quic` protocol rule, which AWS Network Firewall does not support. Example: `reject quic any any -> any any`. |
| **Unsupported Keywords** | 🚨 Critical | The rule uses a keyword AWS Network Firewall does not support (for example `dataset`/`datarep`, `iprep`), or is a SYN-only rule (`flags:S`) to specific destination ports without a flow direction, which AWS Network Firewall rejects. Example: `... (dataset:isset,my-set; ...)`. |
| **PCRE Restrictions** | 🚨 Critical | A `pcre` keyword is used without one of the companion keywords AWS Network Firewall requires (such as `content`, `tls.sni`). Example: a bare `pcre:"/pattern/"` with no anchoring keyword. |
| **Threshold** | ⚠️ Warning | The `threshold` keyword is used; AWS Network Firewall supports it only in a limited capacity. Not an error, but worth confirming the behavior you expect. Example: `... (threshold:type limit, track by_src, count 5, seconds 60; ...)`. |
| **Priority-strict-order** | ⚠️ Warning | A `priority` keyword is used while AWS Network Firewall is in strict evaluation order (its default), where `priority` is not honored — rules run in file order. Example: `... (priority:1; ...)` has no effect. |

## Notes

- Categories marked as AWS-specific (Reject-on-IP, Reject-on-QUIC, Unsupported
  Keywords, PCRE Restrictions, Threshold, Priority-strict-order) reflect
  [AWS Network Firewall Suricata limitations](https://docs.aws.amazon.com/network-firewall/latest/developerguide/suricata-limitations-caveats.html).
- You can ignore findings individually, or ignore an entire Category at once
  from the report's right-click menu. Ignoring the Rule Shadowing category hides
  all three of its severities together.
