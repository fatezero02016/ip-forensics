"""Structured Country x ASN x Carrier x Business Role knowledge base.

Maps well-known autonomous systems to their operating markets, primary business
roles, trusted PTR base domains, and verified registrant aliases. Binding carrier
identities to specific ASNs and markets prevents bare-word substring false
positives (e.g. 'Spectrum Medical' != Charter Spectrum) and separates global
wholesale transit backbones (e.g. AS2914 NTT Global in US) from domestic consumer
ISPs (e.g. AS4713 NTT OCN in JP).

Python 3.8+, standard library only.
"""

from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

# Roles:
#   - consumer_fixed:    Primarily consumer residential broadband (cable/FTTH/DSL)
#   - consumer_mobile:   Primarily cellular mobile / 5G FWA carrier
#   - mixed_fixed_corp:  Major domestic telecom selling both home broadband & corporate static circuits
#   - wholesale_transit: Global Tier-1 transit / wholesale carrier (never self-operated consumer broadband)
#   - cloud_datacenter:  Cloud / VPS / hosting / CDN infrastructure operator

CARRIER_ASNS: Dict[str, Dict[str, Any]] = {
    # --- North America (ARIN) ---
    "7922": {"name": "Comcast Cable", "markets": ("US",), "role": "consumer_fixed",
             "ptr_domains": ("comcast.net",), "aliases": ("comcast", "xfinity")},
    "7018": {"name": "AT&T Services", "markets": ("US",), "role": "mixed_fixed_corp",
             "ptr_domains": ("sbcglobal.net", "att.net", "bellsouth.net"), "aliases": ("at&t", "att", "sbcglobal", "bellsouth")},
    "20115": {"name": "Charter Spectrum", "markets": ("US",), "role": "consumer_fixed",
              "ptr_domains": ("charter.com", "res.rr.com", "spectrum.com"), "aliases": ("charter", "spectrum", "time warner")},
    "11427": {"name": "Charter Spectrum", "markets": ("US",), "role": "consumer_fixed",
              "ptr_domains": ("res.rr.com", "spectrum.com"), "aliases": ("charter", "spectrum", "time warner")},
    "10796": {"name": "Charter Spectrum", "markets": ("US",), "role": "consumer_fixed",
              "ptr_domains": ("res.rr.com", "spectrum.com"), "aliases": ("charter", "spectrum", "time warner")},
    "20001": {"name": "Charter Spectrum", "markets": ("US",), "role": "consumer_fixed",
              "ptr_domains": ("res.rr.com", "spectrum.com"), "aliases": ("charter", "spectrum", "time warner")},
    "11351": {"name": "Charter Spectrum", "markets": ("US",), "role": "consumer_fixed",
              "ptr_domains": ("res.rr.com", "spectrum.com"), "aliases": ("charter", "spectrum", "time warner")},
    "701": {"name": "Verizon Fios / Business", "markets": ("US",), "role": "mixed_fixed_corp",
            "ptr_domains": ("verizon.net",), "aliases": ("verizon", "mci")},
    "22394": {"name": "Verizon Wireless", "markets": ("US",), "role": "consumer_mobile",
              "ptr_domains": ("myvzw.com",), "aliases": ("verizon", "cellco")},
    "21928": {"name": "T-Mobile USA", "markets": ("US",), "role": "consumer_mobile",
              "ptr_domains": (), "aliases": ("t-mobile", "tmobile", "sprint", "metropcs")},
    "22773": {"name": "Cox Communications", "markets": ("US",), "role": "consumer_fixed",
              "ptr_domains": ("cox.net",), "aliases": ("cox communications", "cox")},
    "5650": {"name": "Frontier Communications", "markets": ("US",), "role": "consumer_fixed",
             "ptr_domains": ("frontiernet.net",), "aliases": ("frontier communications",)},
    "812": {"name": "Rogers Communications", "markets": ("CA",), "role": "mixed_fixed_corp",
            "ptr_domains": ("rogers.com",), "aliases": ("rogers",)},
    "577": {"name": "Bell Canada", "markets": ("CA",), "role": "mixed_fixed_corp",
            "ptr_domains": ("bell.ca", "sympatico.ca"), "aliases": ("bell canada",)},
    "852": {"name": "TELUS Communications", "markets": ("CA",), "role": "mixed_fixed_corp",
            "ptr_domains": ("telus.net",), "aliases": ("telus",)},
    "6327": {"name": "Shaw Communications", "markets": ("CA",), "role": "consumer_fixed",
             "ptr_domains": ("shawcable.net",), "aliases": ("shaw",)},

    # --- Europe (RIPE NCC) ---
    "2856": {"name": "BT (British Telecommunications)", "markets": ("GB",), "role": "mixed_fixed_corp",
             "ptr_domains": ("btopenworld.com", "btcentralplus.com"), "aliases": ("british telecommunications", "bt plc")},
    "5089": {"name": "Virgin Media", "markets": ("GB",), "role": "consumer_fixed",
             "ptr_domains": ("virginmedia.com",), "aliases": ("virgin media", "ntl")},
    "5607": {"name": "Sky UK", "markets": ("GB",), "role": "consumer_fixed",
             "ptr_domains": ("skybroadband.com",), "aliases": ("sky uk", "bskyb")},
    "3320": {"name": "Deutsche Telekom", "markets": ("DE",), "role": "mixed_fixed_corp",
             "ptr_domains": ("t-ipconnect.de",), "aliases": ("deutsche telekom", "t-online")},
    "3209": {"name": "Vodafone Germany", "markets": ("DE",), "role": "mixed_fixed_corp",
             "ptr_domains": ("vodafone-ip.de", "kabel-deutschland.de"), "aliases": ("vodafone", "arcor", "kabel deutschland")},
    "3215": {"name": "Orange France", "markets": ("FR",), "role": "mixed_fixed_corp",
             "ptr_domains": ("orange.fr", "wanadoo.fr"), "aliases": ("orange", "france telecom")},
    "12322": {"name": "Free / Iliad", "markets": ("FR",), "role": "consumer_fixed",
              "ptr_domains": ("proxad.net",), "aliases": ("proxad", "free sas", "iliad")},
    "1136": {"name": "KPN Netherlands", "markets": ("NL",), "role": "mixed_fixed_corp",
             "ptr_domains": ("kpn.net", "direct-adsl.nl"), "aliases": ("kpn",)},
    "33915": {"name": "VodafoneZiggo", "markets": ("NL",), "role": "consumer_fixed",
              "ptr_domains": ("ziggo.nl",), "aliases": ("ziggo", "vodafoneziggo")},
    "3303": {"name": "Swisscom", "markets": ("CH",), "role": "mixed_fixed_corp",
             "ptr_domains": ("bluewin.ch",), "aliases": ("swisscom",)},

    # --- Asia-Pacific (APNIC & NIRs) ---
    "2527": {"name": "Sony Network Communications (So-net / NURO)", "markets": ("JP",), "role": "mixed_fixed_corp",
             "ptr_domains": ("nuro.jp", "so-net.ne.jp"), "aliases": ("sony network", "so-net", "nuro")},
    "4713": {"name": "NTT Communications (OCN)", "markets": ("JP",), "role": "mixed_fixed_corp",
             "ptr_domains": ("ocn.ne.jp",), "aliases": ("ntt communications", "ocn", "ntt east", "ntt west")},
    "17676": {"name": "SoftBank BB", "markets": ("JP",), "role": "mixed_fixed_corp",
              "ptr_domains": ("bbtec.net",), "aliases": ("softbank", "bbtec")},
    "2516": {"name": "KDDI Corporation", "markets": ("JP",), "role": "mixed_fixed_corp",
             "ptr_domains": ("au-net.ne.jp", "dion.ne.jp"), "aliases": ("kddi", "au-net")},
    "2518": {"name": "BIGLOBE", "markets": ("JP",), "role": "consumer_fixed",
             "ptr_domains": ("mesh.ad.jp", "biglobe.ne.jp"), "aliases": ("biglobe",)},
    "2497": {"name": "Internet Initiative Japan (IIJ)", "markets": ("JP",), "role": "mixed_fixed_corp",
             "ptr_domains": ("iij.ad.jp",), "aliases": ("internet initiative japan", "iij")},
    "4760": {"name": "HKT / PCCW", "markets": ("HK",), "role": "mixed_fixed_corp",
             "ptr_domains": ("netvigator.com",), "aliases": ("pccw", "hkt", "netvigator")},
    "9269": {"name": "HKBN", "markets": ("HK",), "role": "mixed_fixed_corp",
             "ptr_domains": ("hkbn.net", "ctinets.com"), "aliases": ("hkbn", "hong kong broadband")},
    "9908": {"name": "i-CABLE (HK Cable TV)", "markets": ("HK",), "role": "consumer_fixed",
             "ptr_domains": ("hkcable.com.hk",), "aliases": ("i-cable", "hkcable", "hk cable", "hong kong cable")},
    "9231": {"name": "China Mobile Hong Kong", "markets": ("HK",), "role": "consumer_mobile",
             "ptr_domains": (), "aliases": ("china mobile hong kong", "cmhk")},
    "3462": {"name": "Chunghwa Telecom (HiNet)", "markets": ("TW",), "role": "mixed_fixed_corp",
             "ptr_domains": ("hinet.net",), "aliases": ("chunghwa", "hinet")},
    "24158": {"name": "Taiwan Mobile", "markets": ("TW",), "role": "consumer_mobile",
              "ptr_domains": (), "aliases": ("taiwan mobile",)},
    "9924": {"name": "Taiwan Fixed Network", "markets": ("TW",), "role": "mixed_fixed_corp",
             "ptr_domains": ("tfn.net.tw",), "aliases": ("taiwan fixed", "tfn")},
    "4780": {"name": "FarEasTone / Seednet", "markets": ("TW",), "role": "mixed_fixed_corp",
             "ptr_domains": ("seed.net.tw",), "aliases": ("fareastone", "seednet")},
    "4766": {"name": "Korea Telecom (KT)", "markets": ("KR",), "role": "mixed_fixed_corp",
             "ptr_domains": ("kornet.net",), "aliases": ("korea telecom", "kornet")},
    "9318": {"name": "SK Broadband", "markets": ("KR",), "role": "mixed_fixed_corp",
             "ptr_domains": ("skbroadband.com",), "aliases": ("sk broadband", "hanaro")},
    "3786": {"name": "LG Uplus", "markets": ("KR",), "role": "mixed_fixed_corp",
             "ptr_domains": (), "aliases": ("lg uplus", "dacom")},
    "3758": {"name": "Singtel", "markets": ("SG",), "role": "mixed_fixed_corp",
             "ptr_domains": ("singnet.com.sg",), "aliases": ("singtel", "singnet")},
    "4657": {"name": "StarHub", "markets": ("SG",), "role": "mixed_fixed_corp",
             "ptr_domains": ("starhub.net.sg",), "aliases": ("starhub",)},
    "1221": {"name": "Telstra", "markets": ("AU",), "role": "mixed_fixed_corp",
             "ptr_domains": ("telstra.net",), "aliases": ("telstra",)},
    "7474": {"name": "Optus", "markets": ("AU",), "role": "mixed_fixed_corp",
             "ptr_domains": ("optusnet.com.au",), "aliases": ("optus", "singtel optus")},
    "9299": {"name": "PLDT", "markets": ("PH",), "role": "mixed_fixed_corp",
             "ptr_domains": ("pldt.net",), "aliases": ("pldt",)},
    "4775": {"name": "Globe Telecom", "markets": ("PH",), "role": "mixed_fixed_corp",
             "ptr_domains": ("globelines.com.ph",), "aliases": ("globe telecom", "globelines")},
    "9658": {"name": "Eastern Communications (ETPI)", "markets": ("PH",), "role": "mixed_fixed_corp",
             "ptr_domains": ("eastern-tele.com",), "aliases": ("eastern telecom", "eastern telecommunications", "etpi", "eastern-tele")},
    "17639": {"name": "Converge ICT", "markets": ("PH",), "role": "consumer_fixed",
              "ptr_domains": ("convergeict.com",), "aliases": ("converge ict", "comclark")},
    "4788": {"name": "Telekom Malaysia (Unifi)", "markets": ("MY",), "role": "mixed_fixed_corp",
             "ptr_domains": ("tm.net.my",), "aliases": ("telekom malaysia", "tmnet")},
    "18403": {"name": "FPT Telecom", "markets": ("VN",), "role": "mixed_fixed_corp",
              "ptr_domains": (), "aliases": ("fpt telecom", "fpt-vn", "fpt")},
    "45899": {"name": "VNPT", "markets": ("VN",), "role": "mixed_fixed_corp",
              "ptr_domains": ("vnpt.vn",), "aliases": ("vnpt", "vietnam posts")},
    "7552": {"name": "Viettel Group", "markets": ("VN",), "role": "mixed_fixed_corp",
             "ptr_domains": (), "aliases": ("viettel",)},
    "4134": {"name": "China Telecom (CHINANET)", "markets": ("CN",), "role": "mixed_fixed_corp",
             "ptr_domains": (), "aliases": ("chinanet", "china telecom", "chinatelecom", "ct-ipv6")},
    "4812": {"name": "China Telecom (Shanghai)", "markets": ("CN",), "role": "mixed_fixed_corp",
             "ptr_domains": (), "aliases": ("chinanet", "china telecom", "chinatelecom")},
    "4837": {"name": "China Unicom (CHINA169)", "markets": ("CN",), "role": "mixed_fixed_corp",
             "ptr_domains": (), "aliases": ("china unicom", "china169", "cncgroup", "unicom")},
    "9808": {"name": "China Mobile (CMNET)", "markets": ("CN",), "role": "mixed_fixed_corp",
             "ptr_domains": (), "aliases": ("china mobile", "cmnet", "cmcc")},
    "56040": {"name": "China Mobile (Guangdong)", "markets": ("CN",), "role": "mixed_fixed_corp",
              "ptr_domains": (), "aliases": ("china mobile", "cmnet", "cmcc")},
    "56046": {"name": "China Mobile (Jiangsu)", "markets": ("CN",), "role": "mixed_fixed_corp",
              "ptr_domains": (), "aliases": ("china mobile", "cmnet", "cmcc")},
    "56048": {"name": "China Mobile (Beijing)", "markets": ("CN",), "role": "mixed_fixed_corp",
              "ptr_domains": (), "aliases": ("china mobile", "cmnet", "cmcc")},

    # --- Latin America & Africa ---
    "26599": {"name": "Vivo / Telefonica Brasil", "markets": ("BR",), "role": "mixed_fixed_corp",
              "ptr_domains": ("telesp.net.br", "vivozap.com.br"), "aliases": ("telefonica brasil", "vivo", "telesp")},
    "28573": {"name": "Claro Brasil (NET Virtua)", "markets": ("BR",), "role": "consumer_fixed",
              "ptr_domains": ("virtua.com.br",), "aliases": ("claro", "net servicos", "virtua")},
    "8151": {"name": "Telmex / Uninet", "markets": ("MX",), "role": "mixed_fixed_corp",
             "ptr_domains": ("telmex.net.mx", "uninet-ide.com.mx"), "aliases": ("telmex", "uninet")},
    "37457": {"name": "Telkom South Africa", "markets": ("ZA",), "role": "mixed_fixed_corp",
              "ptr_domains": ("telkomsa.net",), "aliases": ("telkom sa",)},
    "33771": {"name": "Safaricom", "markets": ("KE",), "role": "consumer_mobile",
              "ptr_domains": (), "aliases": ("safaricom",)},

    # --- Global Wholesale / Tier-1 Transit Backbones (never consumer home broadband) ---
    "174": {"name": "Cogent Communications", "markets": (), "role": "wholesale_transit",
            "ptr_domains": ("cogentco.com",), "aliases": ("cogent", "psinet")},
    "2914": {"name": "NTT Global / NTT America", "markets": (), "role": "wholesale_transit",
             "ptr_domains": ("gin.ntt.net",), "aliases": ("ntt america", "ntt global", "verio")},
    "3356": {"name": "Lumen / Level 3", "markets": (), "role": "wholesale_transit",
             "ptr_domains": ("level3.net",), "aliases": ("lumen", "level 3", "centurylink")},
    "3561": {"name": "Savvis / CenturyLink", "markets": (), "role": "wholesale_transit",
             "ptr_domains": ("savvis.net",), "aliases": ("savvis",)},
    "6939": {"name": "Hurricane Electric", "markets": (), "role": "wholesale_transit",
             "ptr_domains": ("he.net",), "aliases": ("hurricane electric",)},
    "3257": {"name": "GTT Communications", "markets": (), "role": "wholesale_transit",
             "ptr_domains": ("gtt.net", "globalcapacity.com"), "aliases": ("gtt", "tinet")},
    "1299": {"name": "Arelion (Telia Carrier)", "markets": (), "role": "wholesale_transit",
             "ptr_domains": ("twelve99.net",), "aliases": ("arelion", "telia carrier")},
    "6461": {"name": "Zayo Bandwidth", "markets": (), "role": "wholesale_transit",
             "ptr_domains": ("zayo.com", "abovenet.net"), "aliases": ("zayo", "abovenet")},
    "21859": {"name": "Zenlayer", "markets": (), "role": "wholesale_transit",
              "ptr_domains": ("zenlayer.net",), "aliases": ("zenlayer",)},

    # --- Major Cloud / Hosting / VPS Operators ---
    "15169": {"name": "Google LLC", "markets": (), "role": "cloud_datacenter",
              "ptr_domains": ("googleusercontent.com", "1e100.net"), "aliases": ("google",)},
    "396982": {"name": "Google Cloud", "markets": (), "role": "cloud_datacenter",
               "ptr_domains": ("googleusercontent.com",), "aliases": ("google",)},
    "16509": {"name": "Amazon AWS", "markets": (), "role": "cloud_datacenter",
              "ptr_domains": ("amazonaws.com",), "aliases": ("amazon",)},
    "14618": {"name": "Amazon AWS", "markets": (), "role": "cloud_datacenter",
              "ptr_domains": ("amazonaws.com",), "aliases": ("amazon",)},
    "8075": {"name": "Microsoft Azure", "markets": (), "role": "cloud_datacenter",
             "ptr_domains": ("cloudapp.net", "azure.com"), "aliases": ("microsoft",)},
    "13335": {"name": "Cloudflare", "markets": (), "role": "cloud_datacenter",
              "ptr_domains": ("cloudflare.com",), "aliases": ("cloudflare",)},
    "14061": {"name": "DigitalOcean", "markets": (), "role": "cloud_datacenter",
              "ptr_domains": ("digitaloceanspaces.com",), "aliases": ("digitalocean",)},
    "20473": {"name": "The Constant Company (Vultr/Choopa)", "markets": (), "role": "cloud_datacenter",
              "ptr_domains": ("vultrusercontent.com", "choopa.net"), "aliases": ("vultr", "choopa", "constant company")},
    "63949": {"name": "Akamai Connected Cloud (Linode)", "markets": (), "role": "cloud_datacenter",
              "ptr_domains": ("linodeusercontent.com", "linode.com"), "aliases": ("linode", "akamai")},
    "24940": {"name": "Hetzner Online", "markets": (), "role": "cloud_datacenter",
              "ptr_domains": ("your-server.de", "hetzner.com", "hetzner.cloud"), "aliases": ("hetzner",)},
    "16276": {"name": "OVH SAS", "markets": (), "role": "cloud_datacenter",
              "ptr_domains": ("ovh.net", "ovh.ca", "ovh.us", "kimsufi.com"), "aliases": ("ovh",)},
    "31898": {"name": "Oracle Cloud", "markets": (), "role": "cloud_datacenter",
              "ptr_domains": ("oraclecloud.com",), "aliases": ("oracle",)},
    "45102": {"name": "Alibaba Cloud", "markets": (), "role": "cloud_datacenter",
              "ptr_domains": ("alicloudecs.com", "aliyun.com"), "aliases": ("alibaba", "aliyun")},
    "132203": {"name": "Tencent Cloud", "markets": (), "role": "cloud_datacenter",
               "ptr_domains": ("myqcloud.com", "tencentcloud.com"), "aliases": ("tencent",)},
    "9009": {"name": "M247 Europe", "markets": (), "role": "cloud_datacenter",
             "ptr_domains": ("as9009.net", "m247.com", "m247.ro"), "aliases": ("m247",)},
    "212238": {"name": "Datacamp Limited", "markets": (), "role": "cloud_datacenter",
               "ptr_domains": ("datapacket.com", "cdn77.com"), "aliases": ("datacamp", "cdn77", "datapacket")},
}

# Consumer PTR base domains derived cleanly from the curated carrier table.
CONSUMER_PTR_DOMAINS = frozenset(
    dom
    for entry in CARRIER_ASNS.values()
    if entry["role"] in ("consumer_fixed", "consumer_mobile", "mixed_fixed_corp")
    for dom in entry["ptr_domains"]
)

HOSTING_PTR_DOMAINS = frozenset(
    dom
    for entry in CARRIER_ASNS.values()
    if entry["role"] in ("wholesale_transit", "cloud_datacenter")
    for dom in entry["ptr_domains"]
) | frozenset({
    "bc.googleusercontent.com", "ip.linodeusercontent.com",
    "contaboserver.net", "contabo.host", "leaseweb.net", "leaseweb.com",
    "scaleway.com", "online.net", "poneytelecom.eu", "ionos.com", "upcloud.host",
    "secureserver.net", "servers.com", "psychz.net", "quadranet.com",
    "colocrossing.com", "hostwindsdns.com", "akamaitechnologies.com",
})

ORG_ALIAS_GROUPS: Tuple[Tuple[str, ...], ...] = tuple(
    entry["aliases"] for entry in CARRIER_ASNS.values() if len(entry["aliases"]) >= 2
)


def lookup_carrier_policy(asns: Sequence[str], country: Optional[str] = None) -> Optional[Dict[str, Any]]:
    """Resolve Country x ASN x Business Role policy for the primary origin ASN.

    Returns a structured dict with:
      - asn, name, role, markets
      - status: one of 'in_market_consumer_fixed', 'in_market_consumer_mobile',
        'in_market_mixed_telecom', 'out_of_market_carrier',
        'wholesale_transit', 'cloud_datacenter'
    """
    cc = (country or "").strip().upper()
    for raw_asn in asns:
        asn = str(raw_asn).strip()
        entry = CARRIER_ASNS.get(asn)
        if not entry:
            continue
        role = entry["role"]
        markets = entry["markets"]
        if role == "cloud_datacenter":
            status = "cloud_datacenter"
        elif role == "wholesale_transit":
            status = "wholesale_transit"
        elif cc and markets and cc not in markets:
            status = "out_of_market_carrier"
        elif role == "consumer_mobile":
            status = "in_market_consumer_mobile"
        elif role == "consumer_fixed":
            status = "in_market_consumer_fixed"
        else:
            status = "in_market_mixed_telecom"
        return {
            "asn": asn,
            "name": entry["name"],
            "role": role,
            "markets": list(markets),
            "status": status,
            "ptr_domains": list(entry["ptr_domains"]),
        }
    return None
