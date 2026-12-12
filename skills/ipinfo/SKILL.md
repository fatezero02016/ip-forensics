---
name: ipinfo
description: >-
  Global deep passive OSINT and network forensics for IPv4 addresses across all
  5 RIRs (ARIN/RIPE/APNIC/LACNIC/AFRINIC) and all 9 NIRs (JPNIC/KRNIC/TWNIC/
  CNNIC/IDNIC/VNNIC/IRINN/NIC.br/NIC.mx). First identifies IP region/RIR, then
  routes queries to the exact regional registries to determine whether an IP is
  a genuine native residential/mobile IP, corporate fixed fiber, hosted static
  ISP, shell-ASN spoofed dual-ISP proxy, datacenter IP, or shared airport exit
  node. Use when the user asks to judge, verify, audit, or deep-dive one or more
  IP addresses (or IP checker screenshots / third-party IP reports) for
  authenticity, residential purity, proxy/VPN/airport detection, or suitability
  for banking, e-commerce, TikTok, AI, or streaming.
---

# IP Forensics (`ipinfo` — 全球通用 IP 真实性与深度溯源)

Perform end-to-end **region-aware** passive investigation of IPv4 addresses
worldwide: **first identify the IP's country, authoritative RIR, and NIR**, then
route registry queries strictly to the matching regional databases alongside
BGP/RPKI routing history, PTR subnet geometry, DNS-over-HTTPS DNSBLs, passive
host telemetry (Shodan InternetDB, GreyNoise, AlienVault OTX, crt.sh), and
multi-source reputation / sharing-scale platforms.

> **Passive OSINT only**: Never run active port scans or intrusive probes
> against target hosts. Rely exclusively on public registries, DNS, BGP, and
> passive intelligence databases.

---

## Workflow

### Step 1: Extract Target IPs
- Extract exact IPv4 addresses from user text, files, or screenshots.
- If a screenshot has small/blurry digits in a table, zoom-crop the IP column
  with Python PIL and inspect it before running queries so no digit is misread.
- If the user uploads screenshots containing proxy credentials (usernames /
  passwords), briefly remind them to redact credentials before sharing images.

### Step 2: Run the Region-First Automated Forensic Script
Locate [ip_forensics.py](./scripts/ip_forensics.py) inside this skill's own
`scripts/` directory and run it with Python 3 (stdlib only, zero external
dependencies):

- **Fast single / batch check**:
  ```bash
  python <skill_dir>/scripts/ip_forensics.py <ip1> [ip2 ...]
  ```
- **Full deep-dive (`--deep`)** — use for single-IP thorough audits, when
  verifying a third-party report, or when an IP looks suspiciously clean on
  surface checkers:
  ```bash
  python <skill_dir>/scripts/ip_forensics.py <ip> --deep
  ```
- **How `ip_forensics.py` routes globally (Phase 1 → Phase 2 → Phase 3)**:
  1. **Phase 1 (Authoritative Region/RIR Identification FIRST)**: Rejects
     private/CGNAT/bogon IPs, then resolves `rdap.org` + authoritative **IANA
     WHOIS (`whois.iana.org`)** fallback + BGP `network-info` + GeoIP to
     determine exact `geo_country`, `registry_country`, `IP_RIR`, `NIR`, and
     `ASN_RIR` **before** calling any regional WHOIS server. Flags both
     `[GEO/REGISTRY COUNTRY MISMATCH!]` and `[CROSS-RIR ASN MISMATCH!]`
     (automatically excluding legacy pre-2000 16-bit ASNs).
  2. **Phase 2 (Targeted Regional Registry Routing)**:
     - Routes ONLY to the authoritative RIR WHOIS/RDAP among all 5 global RIRs:
       **ARIN** (North America + auto-follow any `rwhois://` or cross-RIR
       referral), **RIPE NCC** (Europe/Middle East/Central Asia), **APNIC**
       (Asia-Pacific), **LACNIC** (Latin America/Caribbean), **AFRINIC**
       (Africa).
     - Routes to the exact **National Internet Registry (NIR)** *only* when the
       IP belongs to one of the 9 NIR countries:
       - **JP** → `JPNIC` (`whois.nic.ad.jp`)
       - **KR** → `KRNIC/KISA` (`whois.kisa.or.kr` + `krnic.rdap.apnic.net`)
       - **TW** → `TWNIC` (`twnic.rdap.apnic.net` + APNIC)
       - **CN / ID / VN / IN** → `CNNIC / IDNIC / VNNIC / IRINN` (official APNIC mirrors)
       - **BR** → `NIC.br / Registro.br` (`whois.registro.br` + `rdap.registro.br`)
       - **MX** → `NIC.mx` (via LACNIC WHOIS/RDAP)
       - Non-NIR regions (e.g., **HK, SG, US, GB, DE, AU**) query their RIR directly without calling unrelated NIRs.
     - Automatically queries **Origin ASN WHOIS** whenever `ASN_RIR == RIPE` or
       `ASN_RIR != IP_RIR` (for modern 32-bit ASNs) to catch cross-RIR shell
       ASNs immediately, decodes regional WHOIS encodings cleanly (UTF-8 /
       Latin-1 / CP949 / EUC-JP), and queries global DoH DNSBLs + Tor exit list
       (`torexit.dan.me.uk`), BGP/RPKI/global IRR (`source:`), Shodan,
       GreyNoise, OTX, and multi-source risk/sharing platforms.
     - **Global vs Regional Telemetry Balance**: Always rely on **global**
       sources (`Scamalytics`, `proxycheck`, `ip-api`, `Shodan`, `GreyNoise`,
       `OTX`, DoH DNSBL + Tor) for worldwide VPN/proxy detection; treat
       `CleanIP` and `Ping0` as high-value supplemental **China-outbound
       airport telemetry** (clean there does *not* clear a Western VPN!).
  3. **Phase 3 (`--deep`)**: Full `/24` PTR scan (auto-detects `/28`, `/27`,
     `/26`, `/29` slicing & custom corporate PTRs), regional registry lookup on
     custom-PTR neighbors using the **matched RWHOIS/NIR/RIR**, sibling `/28`
     window Shodan scan, and sibling Ping0 sharing contrast.
- Optional flags: `--json <path>` saves structured results; `--no-web-scrape`
  skips CleanIP/Scamalytics/Ping0/IPRisk HTML fetches for rapid registry triage.

### Step 3: Follow Discovered Leads (Web & Geofeed Research)
Do not stop at raw script output — chase every concrete lead it uncovers:
1. **Unfamiliar `Org-Name`, `owner`, or `Street-Address`** in RIR / RWHOIS / NIR:
   - Search the exact street address to check if it is a **carrier hotel /
     colocation data center** (worldwide hubs: Ashburn/NY/NJ/LA, Frankfurt,
     Amsterdam, London Docklands, Tokyo, Singapore, São Paulo, etc.) or a
     **virtual shell-company / PMB mail-drop address**.
   - Search registrant/customer names and maintainers (`mnt-by`) to uncover
     proxy brands, LIRs, or IP brokers.
2. **Geofeed URLs** found in WHOIS/RADB remarks:
   - Fetch and inspect whether the operator is artificially painting a leased
     block into a target city/country.
3. **Sibling Domains Exposed by Shodan** (from `--deep`):
   - Check `dns.google` A records, `ipinfo.io`, Shodan, and `crt.sh` on sibling
     domains to confirm whether the `/28` is a VPS rack hosting proxy panels or
     AI API relays.
4. **ISP-Specific Policy Verification**:
   - Verify official product boundaries for the local carrier (dynamic vs
     fixed-IP corporate tier, CGNAT / MAP-E port sharing, rDNS conventions).

### Step 4: Classify Using Dual-Axis Verdict
Consult [patterns_and_asns.md](./references/patterns_and_asns.md) and **always
evaluate two independent axes** (never collapse them into one score):

1. **Axis A — IP 血统 (Network Lineage / Origin Authenticity)**
   - Region routing summary (`IP_RIR`, `NIR`, `ASN_RIR` match vs mismatch)
   - Parent block owner vs sub-allocation / SWIP / RWHOIS / NIR recency
   - Multi-year BGP routing history & RPKI validity
   - PTR naming, `/24` subnet geometry, and Spamhaus PBL / SORBS DUL status
2. **Axis B — 实际使用环境纯净度 (Operational / Sharing Hygiene)**
   - Traditional blacklists & threat feeds (DoH DNSBLs, Scamalytics,
     GreyNoise, OTX, proxycheck, ip-api)
   - Behavioral & sharing telemetry (**CleanIP** timezone mismatch / airport
     telemetry, **Ping0** shared-user tier & sibling comparison inside the same
     `/28` window)

### Step 5: Deliver Structured Report
Present findings clearly with raw evidence (never fabricate unqueried data):
1. **Executive Verdict First**: Classification (from the 6 archetypes in
   [patterns_and_asns.md](./references/patterns_and_asns.md)) + Dual-Axis rating
   (**IP 血统** vs **使用环境纯净度**).
2. **Evidence Breakdown**:
   - Region Routing (`Country` / `IP_RIR` / `NIR` / `ASN_RIR`) & Queried Registries
   - ASN & BGP/RPKI history (including upstreams & prefix count)
   - Parent block vs Sub-allocation / RWHOIS / NIR details
   - PTR pattern & `/24` subnet geometry (plus sibling `/28` Shodan/Ping0 if `--deep`)
   - Multi-source blacklist, DoH DNSBL, and sharing/telemetry cross-check
3. **If Verifying a Third-Party Report**: Include a verification table
   separating **Confirmed**, **Missed/Unverified**, and **Refuted/Underestimated**.
4. **Actionable Usage Boundaries**: State suitability for **Banking/Payments/
   Crypto**, **E-commerce / TikTok / Social**, **AI tools**, and **Streaming /
   General browsing**, explicitly checking platform geo-availability for the
   IP's actual country/jurisdiction.

---

## Pitfalls & Validation Rules

- **Region-First Discipline**: Always identify country/RIR first and report ONLY
  the actual registries queried for that region (never mention or query a
  regional NIR that does not govern the IP's actual country/RIR).
- **Fake-IP DNS Pollution**: Never trust OS DNS (`socket.gethostbyname`) for
  DNSBL lookups on machines running local proxy TUN / Fake-IP (`198.18.0.0/15`).
  Always verify DNSBLs over DoH (`dns.google`), handled automatically by
  `ip_forensics.py`.
- **No Unverified Claims**: Report 403/404/429/rate-limited sources honestly
  without guessing or bypassing anti-bot checks.
- **Verify Before Concluding "Personal Home Broadband"**: A genuine consumer
  ISP ASN + standard rDNS does *not* automatically prove a personal home line —
  check `/24` PTR slicing, regional neighbor WHOIS, Spamhaus PBL, and sibling
  Shodan fingerprints to separate real dynamic home pools (`present=256,
  missing=0`, 0 open ports) from corporate `/28` VPS racks.
