# IP Forensics Reference: 5-Layer Forensics, Registries, Archetypes, Carrier ASNs & Buyer Checklist · v1.5.0

Keep `observed_at` and each source's `source_status` alongside every conclusion.

---

## 1. Five-Layer Evidence Hierarchy (Conflict Resolution Order)

When sources disagree, prioritize authoritative infrastructure records over
downstream labels:

| Layer | Question Answered | Primary Sources | Weight in Conflicts |
| :--- | :--- | :--- | :--- |
| **L1 Registry** | Who holds the IP block & sub-allocation? | 5 RIR RDAP/WHOIS, DoH-validated RWHOIS, 4 active NIRs (JP/KR/TW/BR) | **Highest** (authoritative allocation record) |
| **L2 Routing & Peering** | Who announces it on BGP & how do they peer? | RIPEstat (`network-info`, `as-overview`, `rpki`, `routing-history`, `transfer-history`), RADB IRR, **PeeringDB** (`info_type`, `IX`, `Fac`) | **High** (check ASN-vs-RDAP org match & `IX=0` spoofed ISP) |
| **L3 Reputation & DNSBL** | Are global abuse/proxy lists flagging it? | 10-zone DoH DNSBL + Tor, `proxycheck` (`risk=1`), `ip-api`, `ipapi.is`, `Scamalytics`, `Shodan`, `GreyNoise`, `OTX` | **High for Risk Axis**; separate attack lists from mail/policy/Tor |
| **L3+ PTR / Subnet** | What does rDNS & the surrounding `/24` look like? | PTR + **FCrDNS**, `--deep` `/24` boundary slicing + `/24` host-type majority ratio, `/28` Shodan | **Strong Contextual Signal** (never directly attribute neighbor activity to target IP) |
| **L4 CN Telemetry / Checkers** | Is it a shared China-outbound proxy/airport? | `CleanIP`, `Ping0` | **High for CN-outbound sharing risk**; **Low/Demoted** for lineage (Ping0 lacks mobile class & often mislabels shell dual-ISPs) |

---

## 2. Global Registry Routing Matrix (5 RIRs + 9 Official NIR Mappings)

Always identify country & authoritative RIR (`rdap.org` → `whois.iana.org`)
**first**. Only 4 NIR mappings perform additional queries; the other 5 use
their parent RIR directly and are never claimed as separate lookups.

### Five Regional Internet Registries (RIRs)
| RIR | Coverage | WHOIS (`:43`) | RDAP | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **ARIN** | North America (US, CA, ARIN Caribbean) | `whois.arin.net` (`n + <ip>`) | `rdap.arin.net/registry/ip/<ip>` | Follow DoH-validated `rwhois://:4321` referrals (Cogent, Charter, Cox) & cross-RIR referrals |
| **RIPE NCC** | Europe, Middle East, Central Asia | `whois.ripe.net` (`-B <ip>`) | `rdap.db.ripe.net/ip/<ip>` | Inspect `-B AS<asn>` when Origin ASN is in RIPE; watch `ASSIGNED PI` vs `PA` & LIR brokers |
| **APNIC** | Asia-Pacific (HK, SG, AU, JP, KR, TW, CN, ID, IN, VN, PH, MY, TH, etc.) | `whois.apnic.net` (`<ip>`) | `rdap.apnic.net/ip/<ip>` | Direct authority for HK/SG/AU/PH/MY/TH; authoritative mirror for CN/ID/VN/IN |
| **LACNIC** | Latin America & LACNIC Caribbean (BR, MX, AR, CL, CO, PA, etc.) | `whois.lacnic.net` (`<ip>`) | `rdap.lacnic.net/rdap/ip/<ip>` | Covers NIC.mx & refers NIC.br |
| **AFRINIC** | Africa (ZA, NG, KE, EG, MA, SC, MU, etc.) | `whois.afrinic.net` (`-B <ip>`) | `rdap.afrinic.net/rdap/ip/<ip>` | Watch AFRINIC blocks leased and geofeed-painted to US/EU/Asia |

### Nine Official NIR Mappings (4 Additional Lookup Paths + 5 Regional Mirrors)
| Country · NIR | Parent RIR | Actual Data Path |
| :--- | :--- | :--- |
| **JP · JPNIC** | APNIC | **Additional**: `whois.nic.ad.jp` (`<ip>/e` + contact handle `/e`) |
| **KR · KRNIC/KISA** | APNIC | **Additional**: `whois.kisa.or.kr` (`<ip>`) + `krnic.rdap.apnic.net/ip/<ip>` |
| **TW · TWNIC** | APNIC | **Additional**: `twnic.rdap.apnic.net/ip/<ip>` |
| **BR · NIC.br / Registro.br** | LACNIC | **Additional**: `whois.registro.br` (`<ip>`, Latin-1) + `rdap.registro.br/ip/<ip>` |
| **CN · CNNIC, ID · IDNIC, VN · VNNIC, IN · IRINN** | APNIC | **Regional mirror only**: APNIC WHOIS/RDAP |
| **MX · NIC.mx** | LACNIC | **Regional mirror only**: LACNIC WHOIS/RDAP |

---

## 3. Key Cross-Verification Rules (Why Naive Checkers Get Fooled)

1. **ASN-Holder vs RDAP-Registrant Consistency**: When a genuine consumer ISP's
   ASN announces a prefix registered in RDAP to a hosting/AI/proxy company (or
   a shell ASN announces a Cogent block), the org mismatch exposes BYOIP /
   leased ISP-proxy setups immediately.
2. **Bidirectional PeeringDB Check**:
   - *Geofeed-Washed Hosting*: Commercial DBs say `ISP`, while PeeringDB says
     `Content` or PTR says hosting.
   - *PeeringDB-Spoofed Shell ISP*: Shell operators deliberately set PeeringDB
     `info_type = Cable/DSL/ISP` — catch this when `ix_count == 0` coexists
     with Cogent/transit parent blocks, `proxycheck = Hosting`, org mismatch,
     or cross-RIR ASN mismatch.
3. **FCrDNS (Forward-Confirmed rDNS)**: A residential-looking PTR string that
   fails forward `A`/`AAAA` resolution (`fcrdns.verified = false`) lowers PTR
   trust and may indicate stale or spoofed rDNS.
4. **Dual `/24` PTR Analysis (`--deep`)**:
   - *Boundary Slicing* (`/29`..`/25` repeating network+broadcast PTR gaps):
     Distinguishes corporate fixed-IP subnets carved into VPS nodes from
     uniform dynamic consumer pools.
   - *Neighborhood Host-Type Majority Ratio* (`>= 32` named hosts, `> 50%`
     share): Flags when a single IP appears "residential" yet `> 50%` of its
     `/24` neighbors carry `hosting` or `anon` PTR names.
5. **10-Zone DoH DNSBL Tiering**:
   - *Attack / Abuse* (`bl.blocklist.de`, `dnsbl.dronebl.org`, `zen.spamhaus.org`,
     `b.barracudacentral.org`): High-severity abuse signals.
   - *Mail / Range-Collateral* (`bl.spamcop.net`, `psbl.surriel.com`,
     `dnsbl-1.uceprotect.net`, `all.s5h.net`): Separate from attack lists;
     remember UCEPROTECT L1 can flag ranges due to neighbors and dynamic home
     IPs occasionally inherit prior-tenant mail listings.
   - *Policy* (`pbl.spamhaus.org`): Mail direct-send policy — **never abuse**.
   - *Tor* (`torexit.dan.me.uk`): Tor exit record — **not malicious by itself**.
   - *Public-DoH Restricted* (`zen`, `pbl`, `barracudacentral`): NXDOMAIN or
     `127.255.255.254` via `dns.google` is marked `unknown (restricted)`, never
     counted as `not_listed`.
6. **Verified HTTP 404 & WHOIS Truncation Semantics**: Shodan InternetDB and
   GreyNoise HTTP 404 responses are promoted to `source_status: empty` **only**
   when the JSON response body confirms an unindexed/unobserved IP
   (`"No information available"`, `"not observed"`, or `noise: false`); generic
   proxy/gateway HTML 404s stay `error`. PeeringDB empty `data: []` maps to
   `empty`. Partial WHOIS/RWHOIS responses cut short by timeout or byte limits
   are recorded as `partial`.
7. **Routing History vs Transfer History**: `routing_history` (since 2015)
   shows BGP announcements; `transfer_history` shows documented RIR transfers.
   An origin ASN change alone never proves ownership transfer or leasing.
8. **Country × ASN × Carrier × Role KB & Confidence Boundaries**:
   - Carrier identity is bound to `(ASN, market, business_role)` in
     `carrier_kb.py` rather than bare brand substrings — eliminating false
     positives (e.g., `Spectrum Medical` != Charter Spectrum), separating global
     wholesale transit (`AS2914` NTT Global) from domestic consumer telecoms
     (`AS4713` NTT OCN), and flagging out-of-market carrier announcements.
   - Lineage confidence uses three tiers (`低` / `中` / `高`). `高` is strictly
     bounded to multi-source (`>= 3` non-Ping0) corroborated in-market consumer
     carrier or cloud lineage with verified ASN-vs-RDAP org consistency, zero
     conflicts/gaps/caution flags (and `FCrDNS=true` for fixed broadband; mixed
     home+corporate carriers never exceed `中`). It attests **carrier network
     lineage only**, never physical exclusivity or platform acceptance.

---

## 4. The 6 Real-World IP Archetypes

Always present `verdict.lineage` and `verdict.risk` independently alongside the
closest archetype when supported by evidence:

1. **真·物理民宅家宽 (True Consumer Home Fiber/Cable)**
   - Local consumer ISP parent block + matching ASN-vs-RDAP org + multi-year
     continuous BGP history + uniform `/24` dynamic consumer PTRs (no `/28`
     boundary gaps) + clean `/28` Shodan footprint.
2. **真·原生移动/5G 蜂窝或无线家宽 (True Native Mobile / FWA Carrier)**
   - Major mobile carrier parent block & ASN, continuous BGP, absent PTR
     (normal for CGNAT), `ip-api.mobile = true`, `proxycheck.type = Wireless`
     (includes home-routed SIM roaming).
3. **原生企业固定光纤专线 / 切出的独享或共享 VPS (Genuine Corporate Static Fiber / Sliced VPS)**
   - Authentic local telecom parent block & ASN, absent from Spamhaus PBL.
   - **Leads**: `/24` periodic `/28` or `/27` PTR boundary gaps, adjacent `/28`
     corporate neighbors, sibling `/28` Shodan showing cloned Linux VMs
     (`OpenSSH`, Caddy/nginx proxy/AI relays).
   - **Split Verdict**: Strong telecom lineage; hygiene depends strictly on
     whether the tenant is exclusive or a shared airport/proxy exit.
4. **大运营商托管静态 ISP (Tier-1 Consumer-ISP Hosted Static)**
   - Consumer-ISP ASN hosted in a colocation hub (Ashburn VA, Orem UT,
     Frankfurt, Amsterdam, London Docklands, Tokyo, Singapore, São Paulo).
5. **简装版机房/骨干商宽静态 ISP (Backbone / Datacenter Reassigned Static ISP)**
   - Tier-1 transit backbone (`AS174` Cogent, `AS2914` NTT, `AS3356` Lumen,
     `AS3561` Savvis, `AS6939` HE) or DC parent block with recent SWIP/RWHOIS
     reassignment, `*-LEASE` NetName, or carrier-hotel street address.
6. **精装版壳子 ASN / 跨区洗白假双 ISP (Shell-ASN / Cross-Region Spoofed Dual-ISP)**
   - Leased commercial/legacy block (`38.x`, AFRINIC `102.x`/`154.x`, RIPE
     brokered `45.x`/`185.x`) announced by a newly minted shell ASN + custom
     `geofeed.csv` + optional `PeeringDB` `Cable/DSL/ISP` (`IX=0`).
   - **Dead Giveaways**: `[GEO/REGISTRY COUNTRY MISMATCH!]`, `[CROSS-RIR ASN
     MISMATCH!]` (32-bit ASN), ASN-vs-RDAP org mismatch, virtual LLC / PMB
     address, transit/VPS-only upstreams.

---

## 5. Major Genuine Consumer Broadband & Mobile ASNs (5 Continents)

*Baseline reference only — major carriers also sell corporate static circuits
and hosted space under the same ASN, so always verify RDAP org, PTR, and risk.*

- **North America (ARIN)**
  - **US**: Comcast `AS7922`, AT&T `AS7018`, Spectrum/Charter `AS20115`/`AS11427`/`AS10796`, Verizon Fios `AS701`, Verizon Wireless `AS22394`, T-Mobile USA `AS21928`, Cox `AS22773`, Frontier `AS5650`
  - **Canada**: Rogers `AS812`, Bell Canada `AS577`, Telus `AS852`, Videotron `AS5769`, Shaw `AS6327`
- **Europe (RIPE NCC)**
  - **UK**: BT `AS2856`, Virgin Media `AS5089`, Sky UK `AS5607`, TalkTalk `AS13285`
  - **Germany**: Deutsche Telekom `AS3320`, Vodafone DE `AS3209`, 1&1 Versatel `AS8881`, Telefónica O2 `AS6805`
  - **France**: Orange `AS3215`, Free/Iliad `AS12322`, SFR `AS15557`, Bouygues `AS5410`
  - **Netherlands**: KPN `AS1136`, VodafoneZiggo `AS33915`, Odido `AS50266`
  - **Switzerland / Nordics / Southern EU**: Swisscom `AS3303`, Telia `AS3301`, TIM `AS3269`, Telefónica ES `AS3352`, Orange PL `AS5617`
- **Asia-Pacific (APNIC + 7 NIR Mappings)**
  - **Japan (JPNIC)**: Sony So-net/NURO `AS2527`, NTT OCN `AS4713`, BIGLOBE `AS2518`, IIJ `AS2497`, SoftBank `AS17676`, KDDI `AS2516`
  - **Hong Kong**: HKT/PCCW `AS4760`, HKBN `AS9269`, i-CABLE `AS9908`, HGC `AS9304`, CMHK `AS9231`
  - **Taiwan (TWNIC)**: Chunghwa HiNet `AS3462`, Taiwan Mobile `AS24158` / TFN `AS9924`, FarEasTone `AS4780`/`AS9674`
  - **South Korea (KRNIC)**: KT `AS4766`, SK Broadband `AS9318`, LG U+ `AS3786`
  - **Singapore**: Singtel `AS3758`, StarHub `AS4657`, M1 `AS4773`, MyRepublic `AS132602`
  - **Australia**: Telstra `AS1221`, Optus `AS7474`, TPG/iiNet `AS7545`/`AS4739`, Aussie Broadband `AS4764`
  - **Southeast & South Asia**: PH (PLDT `AS9299`, Globe `AS4775`, Converge `AS17639`), MY (TM Unifi `AS4788`), TH (AIS `AS131445`, True `AS7470`), ID (Telkom/IndiHome `AS7713`), VN (VNPT `AS45899`, Viettel `AS7552`, FPT `AS18403`), IN (Jio `AS55836`, Airtel `AS24560`, BSNL `AS9829`)
- **Latin America (LACNIC + 2 NIR Mappings)**
  - **Brazil (NIC.br)**: Vivo/Telefônica `AS26599`/`AS18881`, Claro/NET `AS28573`, Oi `AS7738`
  - **Mexico (NIC.mx)**: Telmex/Uninet `AS8151`, Totalplay `AS17072`, Megacable `AS13999`
  - **Argentina / Chile / Colombia**: Telecom AR `AS7303`, Movistar CL `AS7418`, Entel CL `AS27651`, Claro CO `AS10620`, ETB `AS19429`
- **Africa (AFRINIC)**
  - **South Africa**: Telkom SA `AS37457`, Vodacom `AS36994`, MTN `AS16637`
  - **Nigeria / Kenya / Egypt**: MTN NG `AS29465`, Safaricom `AS33771`, Telecom Egypt `AS8452`
- **Global Non-Residential Transit Backbones (Watch Out)**: Cogent `AS174`, NTT Global `AS2914`, Lumen/Level3 `AS3356`, Savvis `AS3561`, Hurricane Electric `AS6939`, GTT `AS3257`, Arelion `AS1299`, Zayo `AS6461`

---

## 6. Pre-Purchase Vendor Verification Checklist (For Static Residential / Dual-ISP Buyers)

Before paying for a claimed "exclusive static residential / dual-ISP" IP:
1. **Request a sample IP or `/24` prefix upfront** — vendors refusing pre-check
   samples are a major red flag. Run `ip_forensics.py <sample_ip> --deep --country <CC>`.
2. **Verify ASN + RDAP Registrant Match** — ensure the BGP ASN holder matches
   the RDAP/RWHOIS IP registrant (not a Cogent/AFRINIC leased block announced
   by a shell ASN).
3. **Verify Delivery Consistency** — confirm the actual delivered egress IP
   matches the pre-tested ASN and `/24` range (screenshots alone can be stale).
4. **Confirm Policy Restrictions** — many hosted "ISP proxies" block banking,
   payment, or SMTP ports by default even after KYC.

---

## 7. Bounded Usage Risk Reference

*Public database labels cannot guarantee or predict a platform's private risk
engine or content unlocking. Always check platform geo-availability first.*

- **Banking / Payments / High-Sensitivity KYC**: Native mobile SIM roaming or
  verified exclusive residential carries the lowest public-record mismatch;
  avoid shared airport/VPN exits, shell-ASN dual-ISP blocks, and backbone
  leased ranges.
- **E-commerce Stores / Social / TikTok**: Avoid shared airport exits, flagged
  `proxy`/`VPN`/`hosting`/`Tor` blocks, and country/geofeed drift.
- **AI Tools & Streaming**: Check **jurisdiction geo-blocks first** (`CN`, `HK`,
  `MO`, `RU`, `BY`, `IR`, `KP`, `SY`, `CU` are restricted by major Western AI
  services regardless of residential purity), then verify local telecom lineage
  and low sharing/proxy risk.
