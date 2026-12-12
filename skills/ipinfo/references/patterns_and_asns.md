# IP Forensics Reference: Global Registries, Archetypes, Red Flags & Carrier ASNs

## 1. Global Registry Routing Matrix (5 RIRs + 9 Official NIRs)

Always identify the IP's authoritative RIR (`rdap.org` → `whois.iana.org`
fallback) and country **first**, then query only the matching regional
registries:

### Five Regional Internet Registries (RIRs)
| RIR | Coverage | WHOIS (`:43`) | RDAP | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **ARIN** | North America (US, CA, ARIN Caribbean) | `whois.arin.net` (`n + <ip>`) | `rdap.arin.net/registry/ip/<ip>` | Follow `rwhois://` referrals (Cogent, Charter, Cox) & cross-RIR transfers |
| **RIPE NCC** | Europe, Middle East, Central Asia | `whois.ripe.net` (`-B <ip>`) | `rdap.db.ripe.net/ip/<ip>` | Always inspect `-B AS<asn>` whenever Origin ASN is in RIPE; watch `ASSIGNED PI` vs `PA` & LIR brokers |
| **APNIC** | Asia-Pacific (HK, SG, AU, JP, KR, TW, CN, ID, IN, VN, PH, MY, TH, etc.) | `whois.apnic.net` (`<ip>`) | `rdap.apnic.net/ip/<ip>` | Direct authority for non-NIR economies (HK/SG/AU/PH/MY/TH); mirrors CN/ID/VN/IN NIRs |
| **LACNIC** | Latin America & LACNIC Caribbean (BR, MX, AR, CL, CO, PA, etc.) | `whois.lacnic.net` (`<ip>`) | `rdap.lacnic.net/rdap/ip/<ip>` | Use `Accept: application/rdap+json`; covers NIC.mx & proxies NIC.br |
| **AFRINIC** | Africa (ZA, NG, KE, EG, MA, SC, MU, etc.) | `whois.afrinic.net` (`-B <ip>`) | `rdap.afrinic.net/rdap/ip/<ip>` | Watch out for AFRINIC blocks leased out and geofeed-painted to US/EU/Asia |

### All 9 Official National Internet Registries (NIRs)
| Country | NIR | Parent RIR | Authoritative Query Path |
| :--- | :--- | :--- | :--- |
| **JP** (Japan) | **JPNIC** | APNIC | `whois.nic.ad.jp` (`<ip>/e` + contact handle `/e`) |
| **KR** (South Korea) | **KRNIC / KISA** | APNIC | `whois.kisa.or.kr` (`<ip>`) + `krnic.rdap.apnic.net/ip/<ip>` |
| **TW** (Taiwan) | **TWNIC** | APNIC | `twnic.rdap.apnic.net/ip/<ip>` + `whois.apnic.net` |
| **CN** (China Mainland) | **CNNIC** | APNIC | `whois.apnic.net` + `rdap.apnic.net` (official APNIC mirror) |
| **ID** (Indonesia) | **IDNIC / APJII** | APNIC | `whois.apnic.net` + `rdap.apnic.net` (official APNIC mirror) |
| **VN** (Vietnam) | **VNNIC** | APNIC | `whois.apnic.net` + `rdap.apnic.net` (official APNIC mirror) |
| **IN** (India) | **IRINN** | APNIC | `whois.apnic.net` + `rdap.apnic.net` (official APNIC mirror) |
| **BR** (Brazil) | **NIC.br / Registro.br** | LACNIC | `whois.registro.br` (`<ip>`, Latin-1) + `rdap.registro.br/ip/<ip>` |
| **MX** (Mexico) | **NIC.mx** | LACNIC | `whois.lacnic.net` (`<ip>`) + `rdap.lacnic.net/rdap/ip/<ip>` |

---

## 2. The 6 IP Archetypes (Classification Taxonomy)

Always classify into one of these 6 archetypes and rate **Axis A (IP 血统 /
Lineage)** and **Axis B (使用环境纯净度 / Operational Hygiene)** independently:

1. **真·物理民宅家宽 (True Consumer Home Fiber/Cable)**
   - Local consumer ISP parent block + matching local ASN + continuous
     multi-year BGP history + full `/24` uniform consumer rDNS (without `/28`
     network/broadcast gaps) + no VPS cluster in Shodan across sibling IPs.
2. **真·原生移动/5G 蜂窝或无线家宽 (True Native Mobile / FWA Carrier)**
   - Major mobile carrier parent block & ASN, continuous single-ASN BGP
     history, no PTR (normal for CGNAT), `ip-api` `mobile: true`, `proxycheck`
     `type: Wireless`. High trust (including home-routed SIM roaming).
3. **原生企业固定光纤专线 / 切出的独享或共享 VPS (Genuine Corporate Static Fiber / Sliced VPS)**
   - Authentic local telecom parent block & ASN, NOT in Spamhaus PBL.
   - **Signature**: Full `/24` PTR scan shows exact `/28` or `/27` network +
     broadcast gaps; adjacent `/28`s belong to real local enterprises; Shodan
     inside the target `/28` reveals cloned Linux VMs (`Ubuntu/Debian +
     OpenSSH`, Caddy/nginx proxy/AI relays).
   - **Split Verdict**: Lineage **A+**, Hygiene depends on tenant (exclusive
     single-tenant vs public airport/proxy exit).
4. **大运营商托管静态 ISP (Tier-1 Consumer-ISP Hosted Static)**
   - Genuine consumer-ISP ASN hosted in a colocation hub (e.g., Ashburn VA,
     Orem UT, Frankfurt, Amsterdam, London Docklands, Tokyo, Singapore, São
     Paulo). Stronger than datacenter/shell-ASN proxies, but still server-hosted.
5. **简装版机房/骨干商宽静态 ISP (Basic Backbone/Datacenter Reassigned Static ISP)**
   - Tier-1 transit/colocation backbone ASN (`AS174` Cogent, `AS2914` NTT,
     `AS3356` Lumen, `AS3561` Savvis, `AS6939` HE) or datacenter parent block
     with recent SWIP/RWHOIS/sub-allocation reassignment, `*-LEASE` NetName, or
     carrier-hotel data center street address.
6. **精装版壳子 ASN / 跨区洗白假双 ISP (Shell-ASN / Cross-Region Spoofed Dual-ISP)**
   - Leased commercial/legacy block (Cogent `38.x`, AFRINIC `102.x`/`154.x`,
     RIPE brokered `45.x`/`185.x`, etc.) renamed to match a newly created shell
     ASN + custom `geofeed.csv` painting it into a target country/city.
   - **Dead Giveaways**: `[GEO/REGISTRY COUNTRY MISMATCH!]`, `[CROSS-RIR ASN
     MISMATCH!]` (modern 32-bit ASN), virtual shell LLC / mail-drop address,
     LIR/broker `mnt-by`, all-VPS upstream peers.

---

## 3. High-Signal Global Red Flags

| Signal | What It Usually Means |
| :--- | :--- |
| `[GEO/REGISTRY COUNTRY MISMATCH!]` | Leased block from one country/RIR (e.g. AFRINIC/RIPE/LACNIC) geofeed-painted to another country (US/SG/JP/DE) |
| `[CROSS-RIR ASN MISMATCH!]` (32-bit ASN) | Shell ASN (e.g. RIPE `AS20xxxx/21xxxx`) announcing non-EU space to spoof "双 ISP / 原生 IP" |
| Tier-1 transit backbone parent block | Commercial transit/colocation space (e.g., Cogent `AS174`, NTT `AS2914`, Lumen `AS3356` — almost never residential home broadband) |
| NetName contains `LEASE` or recent SWIP/RWHOIS | IP broker leased range |
| Carrier-hotel street address or major DC hub | Colocation rack (verify street address via web search — e.g., major hubs in Ashburn/NY/NJ/LA, Frankfurt, Amsterdam, London Docklands, Tokyo, Singapore, São Paulo) |
| Virtual LLC / PMB mail-drop address | Shell company (registered-agent mass-registration address, PMB mail drop, or virtual office) |
| BGP history flips countries or unrelated orgs | Recycled legacy / brokered IP space |
| Missing PTR at every `/28` or `/27` boundary + Shodan cloned VMs | Corporate fixed-IP block sliced into VPS farm |
| Global VPN/Tor/Proxy flags (`proxycheck`, `ip-api`, `Scamalytics`, `torexit.dan.me.uk`) | Flagged worldwide across Western & global databases |
| `CleanIP` airport timezone flag / high shared-user tier on `Ping0` | High-density China-outbound cross-border proxy sharing *(Note: clean here does NOT prove clean for Western VPNs — always cross-check global sources!)* |

---

## 4. Major Genuine Consumer Broadband & Mobile ASNs Across All 5 Continents

- **North America (ARIN)**
  - **US**: Comcast `AS7922`, AT&T `AS7018`, Spectrum/Charter `AS20115`/`AS11427`/`AS10796`, Verizon Fios `AS701`, Verizon Wireless `AS22394`, T-Mobile USA `AS21928`, Cox `AS22773`, Frontier `AS5650`
  - **Canada**: Rogers `AS812`, Bell Canada `AS577`, Telus `AS852`, Videotron `AS5769`, Shaw `AS6327`
- **Europe (RIPE NCC)**
  - **UK**: BT `AS2856`, Virgin Media `AS5089`, Sky UK `AS5607`, TalkTalk `AS13285`
  - **Germany**: Deutsche Telekom `AS3320`, Vodafone DE `AS3209`, 1&1 Versatel `AS8881`, Telefónica O2 `AS6805`
  - **France**: Orange `AS3215`, Free/Iliad `AS12322`, SFR `AS15557`, Bouygues `AS5410`
  - **Netherlands**: KPN `AS1136`, VodafoneZiggo `AS33915`, Odido `AS50266`
  - **Switzerland / Nordics / Southern EU**: Swisscom `AS3303`, Telia `AS3301`, TIM `AS3269`, Telefónica ES `AS3352`, Orange PL `AS5617`
- **Asia-Pacific (APNIC + 7 NIRs)**
  - **Japan (JPNIC)**: Sony So-net/NURO `AS2527`, NTT OCN `AS4713`, BIGLOBE `AS2518`, IIJ `AS2497`, SoftBank `AS17676`, KDDI `AS2516` *(note: for any ISP offering both personal dynamic and corporate static tiers, always check `/24` PTR slicing & sibling Shodan!)*
  - **Hong Kong**: HKT/PCCW `AS4760`, HKBN `AS9269`, i-CABLE `AS9908`, HGC `AS9304`, CMHK `AS9231`
  - **Taiwan (TWNIC)**: Chunghwa HiNet `AS3462`, Taiwan Mobile/TFN `AS9924`, FarEasTone `AS4780`
  - **South Korea (KRNIC)**: KT `AS4766`, SK Broadband `AS9318`, LG U+ `AS3786`
  - **Singapore**: Singtel `AS3758`, StarHub `AS4657`, M1 `AS4773`, MyRepublic `AS132602`
  - **Australia**: Telstra `AS1221`, Optus `AS7474`, TPG/iiNet `AS7545`/`AS4739`, Aussie Broadband `AS4764`
  - **Southeast & South Asia**: PH (PLDT `AS9299`, Globe `AS4775`, Converge `AS17639`), MY (TM Unifi `AS4788`), TH (AIS `AS131445`, True `AS7470`), ID (Telkom/IndiHome `AS7713`), VN (VNPT `AS45899`, Viettel `AS7552`, FPT `AS18403`), IN (Jio `AS55836`, Airtel `AS24560`, BSNL `AS9829`)
- **Latin America (LACNIC + 2 NIRs)**
  - **Brazil (NIC.br)**: Vivo/Telefônica `AS26599`/`AS18881`, Claro/NET `AS28573`, Oi `AS7738`
  - **Mexico (NIC.mx)**: Telmex/Uninet `AS8151`, Totalplay `AS17072`, Megacable `AS13999`
  - **Argentina / Chile / Colombia**: Telecom AR `AS7303`, Movistar CL `AS7418`, Entel CL `AS27651`, Claro CO `AS10620`, ETB `AS19429`
- **Africa (AFRINIC)**
  - **South Africa**: Telkom SA `AS37457`, Vodacom `AS36994`, MTN `AS16637`
  - **Nigeria / Kenya / Egypt**: MTN NG `AS29465`, Safaricom `AS33771`, Telecom Egypt `AS8452`
- **Global Non-Residential Backbones (Watch Out)**: Cogent `AS174`, NTT Global `AS2914`, Lumen/Level3 `AS3356`, Savvis `AS3561`, Hurricane Electric `AS6939`, GTT `AS3257`, Arelion `AS1299`, Zayo `AS6461`

---

## 5. Scenario Suitability Matrix

- **Banking / Payments / Crypto / High-Risk KYC**:
  - ✅ True native mobile roaming (own SIM) or verified exclusive residential.
  - ❌ Shared airport/VPN exits, shell-ASN dual-ISP, Cogent/NTT leased blocks, P2P rotating pools.
- **E-commerce Stores / TikTok / Main Social Accounts**:
  - ✅ Exclusive physical home broadband or exclusive unshared corporate fiber VPS. Always verify platform geo-availability for the target country.
  - ❌ Shared airport exits, flagged `proxy`/`VPN`/`hosting`/`Tor` blocks, geo-drifted blocks.
- **AI Tools & Streaming**:
  - ✅ Native local ISP lineage in a jurisdiction supported by the target platform (check local geo-restrictions before recommending).
