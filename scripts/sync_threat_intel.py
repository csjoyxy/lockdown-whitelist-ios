#!/usr/bin/env python3
"""Daily zero-dependency threat-intelligence sync for Loon WebKit Shield & IOC list.

Merges handcrafted core rules (`rules/core_webkit_ioc.list`) with high-reputation,
keyless, GitHub-hosted upstream threat feeds:
  1. MVT Official Mobile/iOS Exploit & Spyware IOCs (`mvt-project/mvt-indicators`)
  2. ScamSniffer Active Web3 Crypto Drain & Phishing (`scamsniffer/scam-database`, latest 14 archive days)
  3. OpenPhish Live Active Phishing Feed (`openphish/public_feed`)

Applies strict sanitization, parent-suffix collapse, protected-domain allowlisting,
multi-tenant platform scoping (`DOMAIN` instead of `DOMAIN-SUFFIX`), circuit breakers,
and idempotent diffing so unchanged runs produce zero repository churn.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import ipaddress
import json
import os
import re
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Set, Tuple

ROOT_DIR = Path(__file__).resolve().parent.parent
CORE_LIST_PATH = ROOT_DIR / "rules" / "core_webkit_ioc.list"
OUTPUT_LPX_PATH = ROOT_DIR / "ios_webkit_shield.lpx"
OUTPUT_LIST_PATH = ROOT_DIR / "rules" / "ios_webkit_ioc.list"
OUTPUT_MANIFEST_PATH = ROOT_DIR / "rules" / "sync_manifest.json"

MVT_INDEX_URL = "https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/indicators.yaml"
SCAMSNIFFER_BLACKLIST_API = "https://api.github.com/repos/scamsniffer/scam-database/contents/blacklist"
SCAMSNIFFER_TREE_API_TMPL = "https://api.github.com/repos/scamsniffer/scam-database/git/trees/{sha}"
SCAMSNIFFER_RAW_TMPL = "https://raw.githubusercontent.com/scamsniffer/scam-database/main/blacklist/archive/{name}"
OPENPHISH_FEED_URL = "https://raw.githubusercontent.com/openphish/public_feed/main/feed.txt"

LPX_SOURCE_HASHES = (
    "dd384fe16956b9f69cd864e8b0abad4431b0dc7d41997d5f0fc2a095ef4ead0a, "
    "ac321e6d41adfc15469303f183424d5e7131b54df09e0f2d69954d3c2416a9b5"
)

SCAMSNIFFER_LOOKBACK_DAYS = 14
MIN_MVT_DOMAINS = 500
MAX_SYNC_RULES = 12000

HOSTNAME_RE = re.compile(r"^[a-z0-9.-]+$")
STIX_DOMAIN_RE = re.compile(r"domain-name:value\s*=\s*['\"]([^'\"]+)['\"]")
STIX_IPV4_RE = re.compile(r"ipv4-addr:value\s*=\s*['\"]([^'\"]+)['\"]")
ARCHIVE_FILE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})\.json$")
S3_PATH_ENDPOINT_RE = re.compile(r"^s3(?:[.-][a-z0-9-]+)?\.amazonaws\.com$")

TWO_PART_PUBLIC_SUFFIXES: Set[str] = {
    "co.uk", "com.cn", "gov.cn", "org.cn", "net.cn", "com.hk", "com.tw",
    "co.jp", "co.kr", "com.au", "com.br", "co.za", "org.uk", "ac.uk",
    "gov.uk", "gov.ua", "com.sg", "com.my", "com.tr", "com.mx", "com.ar",
    "co.in", "com.id", "co.nz", "ne.jp", "or.jp", "dn.ua",
}

PROTECTED_ROOT_DOMAINS: Set[str] = {
    "apple.com", "icloud.com", "icloud.com.cn", "mzstatic.com", "cdn-apple.com", "aaplimg.com", "me.com",
    "google.com", "googleapis.com", "gstatic.com", "gmail.com", "youtube.com", "youtu.be", "forms.gle", "goo.gl",
    "github.com", "githubusercontent.com", "gitlab.com", "cloudflare.com", "cloudflare-dns.com", "quad9.net",
    "microsoft.com", "live.com", "office.com", "outlook.com", "bing.com", "sharepoint.com", "onedrive.com",
    "amazon.com", "taobao.com", "tmall.com", "jd.com", "alipay.com", "alicdn.com", "tbcdn.cn",
    "aliyun.com", "aliyuncs.com", "qq.com", "tencent.com", "qcloud.com", "myqcloud.com",
    "wechat.com", "weixin.qq.com", "baidu.com", "bilibili.com", "weibo.com", "zhihu.com",
    "douyin.com", "bytedance.com", "openai.com", "chatgpt.com", "anthropic.com", "claude.ai",
    "zoom.us", "bbc.com", "cnn.com", "wikipedia.org", "wikimedia.org",
    "paypal.com", "stripe.com", "binance.com", "okx.com", "coinbase.com",
    "metamask.io", "token.im", "ledger.com", "trezor.io", "optimizely.com",
    "telegram.org", "t.me", "telegra.ph", "discord.com", "discordapp.com", "whatsapp.com",
    "x.com", "twitter.com", "t.co", "facebook.com", "instagram.com", "linkedin.com", "reddit.com", "tiktok.com",
    "dropbox.com", "box.com", "medium.com", "substack.com", "pastebin.com",
    "bit.ly", "tinyurl.com", "linktr.ee", "shorturl.at", "cutt.ly", "rb.gy", "rebrand.ly",
    "vk.com", "ok.ru", "ipfs.io", "dweb.link", "w3s.link",
}

SHARED_MULTI_TENANT_SUFFIXES: Set[str] = {
    "github.io", "gitlab.io", "pages.dev", "workers.dev", "r2.dev", "trycloudflare.com",
    "vercel.app", "netlify.app", "web.app", "firebaseapp.com", "firebaseio.com",
    "appspot.com", "herokuapp.com", "azurewebsites.net", "cloudfront.net", "amazonaws.com",
    "googleusercontent.com", "blogspot.com", "wordpress.com", "wixsite.com", "weebly.com",
    "framer.app", "typedream.app", "notion.site", "canva.site", "duckdns.org",
    "ddns.net", "no-ip.org", "ngrok.io", "ngrok-free.app", "surge.sh",
    "render.com", "onrender.com", "fly.dev", "railway.app", "replit.app",
    "glitch.me", "pythonanywhere.com", "myshopify.com", "craftum.io", "tilda.ws",
    "carrd.co", "godaddysites.com", "webflow.io", "bubbleapps.io",
}

PUBLIC_DNS_IPS: Set[str] = {
    "1.1.1.1", "1.1.1.2", "1.0.0.1", "1.0.0.2",
    "8.8.8.8", "8.8.4.4",
    "9.9.9.9", "149.112.112.112",
    "223.5.5.5", "223.6.6.6",
    "119.29.29.29", "114.114.114.114",
}


def http_get_text(url: str, timeout: int = 20, max_attempts: int = 3) -> str:
    parsed = urllib.parse.urlparse(url)
    headers = {
        "User-Agent": "lockdown-whitelist-ios-sync/1.0",
        "Accept": "application/vnd.github+json, text/plain, */*",
    }
    token = os.environ.get("GITHUB_TOKEN", "").strip()
    if token and parsed.hostname == "api.github.com":
        headers["Authorization"] = f"Bearer {token}"

    last_err: Optional[Exception] = None
    for attempt in range(1, max_attempts + 1):
        req = urllib.request.Request(url, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                charset = resp.headers.get_content_charset() or "utf-8"
                return resp.read().decode(charset, errors="replace")
        except urllib.error.HTTPError as exc:
            last_err = exc
            # Do not retry unauthenticated rate-limit or 404 errors
            if exc.code in (403, 404, 429) and not (exc.code in (403, 429) and token):
                break
            if attempt < max_attempts:
                time.sleep(1.5 * (2 ** (attempt - 1)))
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last_err = exc
            if attempt < max_attempts:
                time.sleep(1.5 * (2 ** (attempt - 1)))
    raise RuntimeError(f"Failed GET {url}: {last_err}")


def http_get_optional_text(url: str, timeout: int = 12) -> Optional[str]:
    try:
        return http_get_text(url, timeout=timeout, max_attempts=2)
    except RuntimeError as exc:
        if "404" in str(exc):
            return None
        raise


def parse_mvt_indicators_yaml(yaml_text: str) -> List[Dict[str, str]]:
    """Lightweight stdlib parser for mvt-project/mvt-indicators indicators.yaml."""
    entries: List[Dict[str, str]] = []
    cur: Optional[Dict[str, str]] = None
    in_github_block = False

    for raw_line in yaml_text.splitlines():
        if not raw_line.strip() or raw_line.lstrip().startswith("#"):
            continue
        indent = len(raw_line) - len(raw_line.lstrip(" "))
        stripped = raw_line.strip()

        if stripped == "indicators:":
            continue

        if stripped == "-" or stripped.startswith("- "):
            if cur:
                entries.append(cur)
            cur = {}
            in_github_block = False
            rest = stripped[1:].strip()
            if ":" in rest:
                k, v = rest.split(":", 1)
                cur[k.strip()] = v.strip().strip("'\"")
            continue

        if cur is None:
            continue

        if stripped == "github:":
            in_github_block = True
            continue

        if indent <= 4:
            in_github_block = False

        if ":" in stripped and not stripped.startswith("- "):
            k, v = stripped.split(":", 1)
            k = k.strip()
            v = v.strip().strip("'\"")
            if in_github_block and k in ("owner", "repo", "branch", "path"):
                cur[f"github.{k}"] = v
            elif k in ("type", "name", "url", "download_url"):
                cur[k] = v

    if cur:
        entries.append(cur)
    return entries


def is_valid_hostname(host: str) -> bool:
    if not host or len(host) > 253:
        return False
    if "*" in host or "/" in host or " " in host or "," in host:
        return False
    if not HOSTNAME_RE.match(host):
        return False
    labels = host.split(".")
    if len(labels) < 2:
        return False
    if any(not lbl or len(lbl) > 63 or lbl.startswith("-") or lbl.endswith("-") for lbl in labels):
        return False
    tld = labels[-1]
    if len(tld) < 2 or not tld.isalpha():
        return False
    try:
        ipaddress.ip_address(host)
        return False
    except ValueError:
        pass
    return True


def matches_root_or_subdomain(host: str, roots: Set[str]) -> bool:
    parts = host.split(".")
    for i in range(len(parts) - 1):
        cand = ".".join(parts[i:])
        if cand in roots:
            return True
    return False


def classify_domain_rule(raw_domain: str) -> Tuple[Optional[Tuple[str, str]], Optional[str]]:
    """Sanitize domain and classify as ('DOMAIN-SUFFIX', target) or ('DOMAIN', target).

    Returns (rule_tuple, rejection_reason).
    """
    host = raw_domain.strip().lower().rstrip(".")
    if not host:
        return None, "empty"

    if host.startswith("http://") or host.startswith("https://"):
        parsed = urllib.parse.urlparse(host)
        host = (parsed.hostname or "").lower().rstrip(".")

    if not is_valid_hostname(host):
        return None, "invalid_hostname"

    if host in TWO_PART_PUBLIC_SUFFIXES:
        return None, "public_suffix"

    if matches_root_or_subdomain(host, PROTECTED_ROOT_DOMAINS):
        return None, "protected_root"

    if host in SHARED_MULTI_TENANT_SUFFIXES:
        return None, "shared_suffix_root"

    # Shared multi-tenant subdomain: restrict strictly to exact DOMAIN match
    if matches_root_or_subdomain(host, SHARED_MULTI_TENANT_SUFFIXES):
        if S3_PATH_ENDPOINT_RE.match(host):
            return None, "shared_service_endpoint"
        return ("DOMAIN", host), None

    labels = host.split(".")
    if labels[0] == "www":
        stripped_host = ".".join(labels[1:])
        stripped_labels = stripped_host.split(".")
        is_dedicated_2_label = len(stripped_labels) == 2 and stripped_host not in TWO_PART_PUBLIC_SUFFIXES
        is_3_label_cctld = len(stripped_labels) == 3 and ".".join(stripped_labels[1:]) in TWO_PART_PUBLIC_SUFFIXES
        if is_dedicated_2_label or is_3_label_cctld:
            host = stripped_host
            labels = stripped_labels
            if host in TWO_PART_PUBLIC_SUFFIXES:
                return None, "public_suffix"
            if matches_root_or_subdomain(host, PROTECTED_ROOT_DOMAINS):
                return None, "protected_root"
            if host in SHARED_MULTI_TENANT_SUFFIXES:
                return None, "shared_suffix_root"

    has_gov_edu = any(seg in ("gov", "edu") for seg in labels)
    if has_gov_edu:
        return ("DOMAIN", host), None

    is_3_label_under_two_part_psl = (
        len(labels) == 3 and ".".join(labels[1:]) in TWO_PART_PUBLIC_SUFFIXES
    )
    if len(labels) >= 3 and not is_3_label_under_two_part_psl:
        return ("DOMAIN", host), None

    return ("DOMAIN-SUFFIX", host), None


def sanitize_ipv4(raw_ip: str) -> Optional[str]:
    cand = raw_ip.strip()
    if "/" in cand:
        return None
    try:
        ip_obj = ipaddress.IPv4Address(cand)
    except ValueError:
        return None
    if not ip_obj.is_global:
        return None
    ip_str = str(ip_obj)
    if ip_str in PUBLIC_DNS_IPS:
        return None
    return ip_str


def parse_core_rules(core_lines: Iterable[str]) -> Tuple[Set[str], Set[str], Set[str]]:
    exact_domains: Set[str] = set()
    suffixes: Set[str] = set()
    ip_cidrs: Set[str] = set()
    for raw in core_lines:
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split(",")]
        rtype = parts[0]
        if rtype == "DOMAIN" and len(parts) >= 2:
            exact_domains.add(parts[1].lower())
        elif rtype == "DOMAIN-SUFFIX" and len(parts) >= 2:
            suffixes.add(parts[1].lower())
        elif rtype == "IP-CIDR" and len(parts) >= 2:
            ip_cidrs.add(parts[1])
    return exact_domains, suffixes, ip_cidrs


def fetch_mvt_indicators() -> Tuple[List[str], List[str], List[str]]:
    yaml_text = http_get_text(MVT_INDEX_URL, timeout=20)
    entries = parse_mvt_indicators_yaml(yaml_text)

    domains: List[str] = []
    seen_domains: Set[str] = set()
    ips: List[str] = []
    seen_ips: Set[str] = set()
    bundle_names: List[str] = []

    for entry in entries:
        name = entry.get("name", "")
        repo = entry.get("github.repo", "")
        if "stalkerware" in name.lower() or "stalkerware" in repo.lower():
            continue

        raw_url: Optional[str] = None
        if all(k in entry for k in ("github.owner", "github.repo", "github.branch", "github.path")):
            raw_url = (
                f"https://raw.githubusercontent.com/{entry['github.owner']}/"
                f"{entry['github.repo']}/{entry['github.branch']}/{entry['github.path']}"
            )
        elif entry.get("download_url"):
            raw_url = entry["download_url"]
        elif entry.get("url") and entry["url"].endswith(".stix2"):
            raw_url = entry["url"]

        if not raw_url:
            continue

        stix_raw = http_get_text(raw_url, timeout=25)
        bundle_names.append(name or raw_url.rsplit("/", 1)[-1])

        for dom in STIX_DOMAIN_RE.findall(stix_raw):
            d = dom.strip().lower().rstrip(".")
            if d and d not in seen_domains:
                seen_domains.add(d)
                domains.append(d)

        for ip_s in STIX_IPV4_RE.findall(stix_raw):
            ip_c = ip_s.strip()
            if ip_c and ip_c not in seen_ips:
                seen_ips.add(ip_c)
                ips.append(ip_c)

    return domains, ips, bundle_names


def _fetch_scamsniffer_via_raw_date_probe(days: int) -> Tuple[List[str], Dict[str, str]]:
    """Fallback when api.github.com is unauthenticated rate-limited: probe recent UTC dates."""
    today = datetime.datetime.now(datetime.timezone.utc).date()
    candidate_names = [
        f"{(today - datetime.timedelta(days=offset)).isoformat()}.json"
        for offset in range(0, 45)
    ]

    found_contents: Dict[str, str] = {}

    def fetch_one(fname: str) -> Tuple[str, Optional[str]]:
        return fname, http_get_optional_text(SCAMSNIFFER_RAW_TMPL.format(name=fname), timeout=12)

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        # First probe recent 25 calendar days, then older 20 only if needed
        for chunk in (candidate_names[:25], candidate_names[25:]):
            results = list(pool.map(fetch_one, chunk))
            for fname, body in results:
                if body is not None:
                    found_contents[fname] = body
            if len(found_contents) >= days:
                break

    selected_files = sorted(found_contents.keys(), reverse=True)[:days]
    if not selected_files:
        raise RuntimeError("No YYYY-MM-DD.json archive files found via raw.githubusercontent.com probe")
    return selected_files, found_contents


def fetch_scamsniffer_recent(days: int = SCAMSNIFFER_LOOKBACK_DAYS) -> Tuple[List[str], List[str]]:
    prefetched: Dict[str, str] = {}
    selected_files: List[str] = []

    try:
        blacklist_raw = http_get_text(SCAMSNIFFER_BLACKLIST_API, timeout=20)
        blacklist_items = json.loads(blacklist_raw)
        archive_sha = None
        for item in blacklist_items:
            if isinstance(item, dict) and item.get("name") == "archive":
                archive_sha = item.get("sha")
                break
        if not archive_sha:
            raise RuntimeError("Could not locate 'archive' folder SHA in scamsniffer/scam-database/blacklist")

        tree_raw = http_get_text(SCAMSNIFFER_TREE_API_TMPL.format(sha=archive_sha), timeout=20)
        tree_data = json.loads(tree_raw)
        archive_files = [
            node["path"]
            for node in tree_data.get("tree", [])
            if isinstance(node, dict) and ARCHIVE_FILE_RE.match(node.get("path", ""))
        ]
        archive_files.sort(reverse=True)
        selected_files = archive_files[:days]
        if not selected_files:
            raise RuntimeError("No YYYY-MM-DD.json files found in scamsniffer/scam-database archive tree")
    except RuntimeError as exc:
        if "403" in str(exc) or "429" in str(exc):
            selected_files, prefetched = _fetch_scamsniffer_via_raw_date_probe(days)
        else:
            raise

    domains: List[str] = []
    seen: Set[str] = set()
    for fname in selected_files:
        content_raw = prefetched.get(fname) or http_get_text(SCAMSNIFFER_RAW_TMPL.format(name=fname), timeout=20)
        parsed = json.loads(content_raw)
        if isinstance(parsed, dict) and isinstance(parsed.get("domains"), list):
            cand_list = parsed["domains"]
        elif isinstance(parsed, list):
            cand_list = parsed
        else:
            raise RuntimeError(f"Unexpected JSON schema in ScamSniffer archive file: {fname}")

        for item in cand_list:
            if not isinstance(item, str):
                continue
            d = item.strip().lower().rstrip(".")
            if d and d not in seen:
                seen.add(d)
                domains.append(d)

    return domains, selected_files


def fetch_openphish_domains() -> List[str]:
    feed_text = http_get_text(OPENPHISH_FEED_URL, timeout=20)
    domains: List[str] = []
    seen: Set[str] = set()
    for line in feed_text.splitlines():
        url_str = line.strip()
        if not url_str or url_str.startswith("#"):
            continue
        parsed = urllib.parse.urlparse(url_str)
        host = (parsed.hostname or "").strip().lower().rstrip(".")
        if not host or host in seen:
            continue
        # OpenPhish: domain-only (skip bare IPs to prevent shared-host collateral blocks)
        try:
            ipaddress.ip_address(host)
            continue
        except ValueError:
            pass
        seen.add(host)
        domains.append(host)
    return domains


def extract_lpx_rule_lines(lpx_text: str) -> List[str]:
    lines: List[str] = []
    in_rule = False
    for raw in lpx_text.splitlines():
        s = raw.strip()
        if not s:
            continue
        if s.startswith("[") and s.endswith("]"):
            in_rule = (s == "[Rule]")
            continue
        if in_rule and not s.startswith("#"):
            lines.append(s)
    return lines


def extract_list_rule_lines(list_text: str) -> List[str]:
    return [
        raw.strip()
        for raw in list_text.splitlines()
        if raw.strip() and not raw.strip().startswith("#")
    ]


def build_synced_rules(
    core_exact: Set[str],
    core_suffixes: Set[str],
    core_ip_cidrs: Set[str],
    mvt_domains: List[str],
    mvt_ips: List[str],
    scamsniffer_domains: List[str],
    openphish_domains: List[str],
) -> Tuple[Dict[str, List[str]], Dict[str, int]]:
    stats: Dict[str, int] = {
        "filtered_out": 0,
        "dedup_skipped": 0,
        "parent_collapsed": 0,
        "capped_dropped": 0,
    }

    # Preserve deterministic priority: 1) MVT domains/IPs, 2) ScamSniffer, 3) OpenPhish
    staged_entries: List[Tuple[str, str, str]] = []  # (section_key, rtype, target)
    seen_rules: Set[Tuple[str, str]] = set()

    def process_domain_stream(section_key: str, raw_domains: List[str]) -> None:
        for raw_dom in raw_domains:
            classified, reason = classify_domain_rule(raw_dom)
            if classified is None:
                stats["filtered_out"] += 1
                continue
            rtype, target = classified

            # Covered by handcrafted core rules?
            if matches_root_or_subdomain(target, core_suffixes):
                stats["dedup_skipped"] += 1
                continue
            if rtype == "DOMAIN" and target in core_exact:
                stats["dedup_skipped"] += 1
                continue

            if (rtype, target) in seen_rules:
                stats["dedup_skipped"] += 1
                continue

            seen_rules.add((rtype, target))
            staged_entries.append((section_key, rtype, target))

    process_domain_stream("mvt", mvt_domains)

    for raw_ip in mvt_ips:
        ip_str = sanitize_ipv4(raw_ip)
        if not ip_str:
            stats["filtered_out"] += 1
            continue
        cidr = f"{ip_str}/32"
        if cidr in core_ip_cidrs or ("IP-CIDR", cidr) in seen_rules:
            stats["dedup_skipped"] += 1
            continue
        seen_rules.add(("IP-CIDR", cidr))
        staged_entries.append(("mvt", "IP-CIDR", cidr))

    process_domain_stream("scamsniffer", scamsniffer_domains)
    process_domain_stream("openphish", openphish_domains)

    # Second pass: collapse any DOMAIN or narrower DOMAIN-SUFFIX covered by a broader upstream DOMAIN-SUFFIX
    all_upstream_suffixes: Set[str] = {
        target for (_, rtype, target) in staged_entries if rtype == "DOMAIN-SUFFIX"
    }

    collapsed_entries: List[Tuple[str, str, str]] = []
    for sec, rtype, target in staged_entries:
        if rtype == "DOMAIN" and matches_root_or_subdomain(target, all_upstream_suffixes):
            stats["parent_collapsed"] += 1
            continue
        if rtype == "DOMAIN-SUFFIX":
            parts = target.split(".")
            parent_covered = any(
                ".".join(parts[i:]) in all_upstream_suffixes
                for i in range(1, len(parts) - 1)
            )
            if parent_covered:
                stats["parent_collapsed"] += 1
                continue
        collapsed_entries.append((sec, rtype, target))

    # Enforce MAX_SYNC_RULES cap preserving source priority (MVT -> ScamSniffer -> OpenPhish)
    if len(collapsed_entries) > MAX_SYNC_RULES:
        stats["capped_dropped"] = len(collapsed_entries) - MAX_SYNC_RULES
        collapsed_entries = collapsed_entries[:MAX_SYNC_RULES]

    by_section: Dict[str, List[str]] = {"mvt": [], "scamsniffer": [], "openphish": []}
    for sec, rtype, target in collapsed_entries:
        if rtype == "IP-CIDR":
            by_section[sec].append(f"IP-CIDR,{target},REJECT,no-resolve")
        else:
            by_section[sec].append(f"{rtype},{target},REJECT")

    return by_section, stats


def render_standalone_list(core_text: str, sections: Dict[str, List[str]]) -> str:
    parts: List[str] = [
        "# iOS WebKit 水坑与在野漏洞利用链 IOC 拦截规则集（Loon / Surge / Shadowrocket 兼容）",
        "# 适用场景：iOS 15–17（如 iOS 16.4.1 巨魔环境）防御已知 WebKit RCE 水坑投放与植入体外联",
        "# 防护策略：核心精选规则 (rules/core_webkit_ioc.list) + 每日自动同步 MVT / ScamSniffer / OpenPhish 高信誉开源情报",
        "# 零误伤原则：严格清洗保留根域、多租户共享后缀降级为精确 DOMAIN 匹配，并通过国内外高频站点零误杀门禁校验",
        "",
        core_text.rstrip(),
        "",
        "# --- 6. Daily Auto-Synced Open-Source Threat Intelligence (Managed by scripts/sync_threat_intel.py) ---",
        f"# 6A. MVT Official Mobile/iOS Exploit & Spyware IOCs ({len(sections['mvt'])} rules)",
        *sections["mvt"],
        "",
        f"# 6B. ScamSniffer Active Web3 Crypto Drainers & Phishing (Last {SCAMSNIFFER_LOOKBACK_DAYS} Days · {len(sections['scamsniffer'])} rules)",
        *sections["scamsniffer"],
        "",
        f"# 6C. OpenPhish Live Active Phishing Domains ({len(sections['openphish'])} rules)",
        *sections["openphish"],
        "",
    ]
    return "\n".join(parts)


def render_lpx_plugin(date_str: str, core_text: str, sections: Dict[str, List[str]]) -> str:
    parts: List[str] = [
        "#!name = iOS WebKit 水坑与漏洞链防护",
        "#!desc = 面向 iOS 15–17（含 16.4.1）老版本浏览器的零延迟网络防线：每日自动同步 MVT 移动间谍软件、ScamSniffer 盗币钓鱼与 OpenPhish 实时情报，精准阻断 Coruna / DarkSword / 三角行动 / OPTIMJACK 水坑域名、漏洞载荷与高危第三方动态注入脚本（不改全局 DNS、0 MitM、0 额外耗电）",
        "#!author = csjoyxy",
        "#!homepage = https://github.com/csjoyxy/lockdown-whitelist-ios",
        "#!icon = https://raw.githubusercontent.com/Koolson/Qure/master/IconSet/Color/Lock.png",
        f"#!source = {LPX_SOURCE_HASHES}",
        "#!system = iOS,iPadOS,macOS",
        "#!system_version = 15",
        "#!loon_version = 3.2.0(733)",
        f"#!date = {date_str}",
        "#!tag = 安全,WebKit,水坑防护,IOC",
        "#!type = normal",
        "",
        "[Argument]",
        "check_doh = switch,true,tag=自检时顺带测速安全DoH,desc=点击「立即自检防护与安全DoH延迟」时，顺带测试本机直连 Cloudflare(1.1.1.2) 与 Quad9(9.9.9.9) 恶意域名拦截 DoH 的响应耗时，方便评估是否开启可选安全 DoH 插件",
        "",
        "[Rule]",
        "# 0. 本机安全自检无害探针（RFC 2606 保留域，永不外联公网）",
        "DOMAIN,canary.webkit-shield.invalid,REJECT",
        "",
        core_text.rstrip(),
        "",
        "# 6. 每日自动同步开源安全情报（由 GitHub Actions sync-threat-intel 自动更新）",
        f"# 6A. MVT 官方移动漏洞与间谍软件 IOC 指标库 ({len(sections['mvt'])} 条)",
        *sections["mvt"],
        "",
        f"# 6B. ScamSniffer 近 {SCAMSNIFFER_LOOKBACK_DAYS} 天活跃加密钱包盗币与钓鱼域名 ({len(sections['scamsniffer'])} 条)",
        *sections["scamsniffer"],
        "",
        f"# 6C. OpenPhish 实时活跃钓鱼网站域名 ({len(sections['openphish'])} 条)",
        *sections["openphish"],
        "",
        "[Script]",
        "generic script-path=https://raw.githubusercontent.com/csjoyxy/lockdown-whitelist-ios/main/scripts/webkit_shield_check.js,timeout=12,tag=立即自检防护与安全DoH延迟,img-url=checkmark.shield.fill.system,argument=[{check_doh}]",
        "",
    ]
    return "\n".join(parts)


def write_step_summary(
    date_str: str,
    changed: bool,
    core_rule_count: int,
    sections: Dict[str, List[str]],
    stats: Dict[str, int],
    mvt_raw_doms: int,
    mvt_raw_ips: int,
    scam_raw_doms: int,
    openphish_raw_doms: int,
    lpx_bytes: int,
) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_path:
        return

    auto_total = sum(len(v) for v in sections.values())
    total_rules = core_rule_count + auto_total
    lines = [
        f"### 🛡️ Threat-Intel Sync Summary (`{date_str}`)",
        "",
        f"- Status: **{'Updated' if changed else 'No rule changes detected'}**",
        f"- Output size: `ios_webkit_shield.lpx` = **{lpx_bytes / 1024:.1f} KB** ({total_rules} total rules in `rules/ios_webkit_ioc.list`)",
        "",
        "| Source | Raw Fetched | Kept Rules |",
        "| --- | ---: | ---: |",
        f"| Handcrafted Core (`core_webkit_ioc.list`) | {core_rule_count} | {core_rule_count} |",
        f"| MVT Indicators (`mvt-project/mvt-indicators`) | {mvt_raw_doms} dom + {mvt_raw_ips} IP | {len(sections['mvt'])} |",
        f"| ScamSniffer (`scam-database`, {SCAMSNIFFER_LOOKBACK_DAYS}d) | {scam_raw_doms} | {len(sections['scamsniffer'])} |",
        f"| OpenPhish (`public_feed`) | {openphish_raw_doms} | {len(sections['openphish'])} |",
        "",
        f"- Filtered (invalid/protected/public-suffix): `{stats['filtered_out']}` | "
        f"Deduplicated: `{stats['dedup_skipped']}` | "
        f"Collapsed under parent suffix: `{stats['parent_collapsed']}` | "
        f"Cap dropped: `{stats['capped_dropped']}`",
        "",
    ]
    with open(summary_path, "a", encoding="utf-8") as fh:
        fh.write("\n".join(lines))


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Sync daily WebKit & threat intel into Loon plugin & IOC list.")
    parser.add_argument("--force", action="store_true", help="Write outputs even if rule lines are unchanged.")
    args = parser.parse_args(argv)

    if not CORE_LIST_PATH.is_file():
        print(f"ERROR: Core rule file not found: {CORE_LIST_PATH}", file=sys.stderr)
        return 1

    core_text = CORE_LIST_PATH.read_text(encoding="utf-8")
    core_lines = core_text.splitlines()
    core_exact, core_suffixes, core_ip_cidrs = parse_core_rules(core_lines)
    core_rule_lines = [l.strip() for l in core_lines if l.strip() and not l.strip().startswith("#")]

    # Fetch upstream feeds
    mvt_domains, mvt_ips, mvt_bundles = fetch_mvt_indicators()
    if len(mvt_domains) < MIN_MVT_DOMAINS:
        print(
            f"ERROR: Circuit breaker tripped! MVT returned only {len(mvt_domains)} domains (< {MIN_MVT_DOMAINS}).",
            file=sys.stderr,
        )
        return 1

    scam_domains, scam_files = fetch_scamsniffer_recent(SCAMSNIFFER_LOOKBACK_DAYS)
    openphish_domains = fetch_openphish_domains()

    sections, stats = build_synced_rules(
        core_exact=core_exact,
        core_suffixes=core_suffixes,
        core_ip_cidrs=core_ip_cidrs,
        mvt_domains=mvt_domains,
        mvt_ips=mvt_ips,
        scamsniffer_domains=scam_domains,
        openphish_domains=openphish_domains,
    )

    cst_tz = datetime.timezone(datetime.timedelta(hours=8))
    date_str = datetime.datetime.now(cst_tz).strftime("%Y-%m-%d")

    new_list_text = render_standalone_list(core_text, sections)
    new_lpx_text = render_lpx_plugin(date_str, core_text, sections)

    expected_list_rules = extract_list_rule_lines(new_list_text)
    expected_lpx_rules = extract_lpx_rule_lines(new_lpx_text)

    rules_unchanged = False
    if OUTPUT_LIST_PATH.is_file() and OUTPUT_LPX_PATH.is_file():
        existing_list_rules = extract_list_rule_lines(OUTPUT_LIST_PATH.read_text(encoding="utf-8"))
        existing_lpx_rules = extract_lpx_rule_lines(OUTPUT_LPX_PATH.read_text(encoding="utf-8"))
        if existing_list_rules == expected_list_rules and existing_lpx_rules == expected_lpx_rules:
            rules_unchanged = True

    if rules_unchanged and not args.force:
        print(
            f"No rule changes detected (core={len(core_rule_lines)}, "
            f"mvt={len(sections['mvt'])}, scamsniffer={len(sections['scamsniffer'])}, "
            f"openphish={len(sections['openphish'])}); skipping write."
        )
        lpx_bytes = OUTPUT_LPX_PATH.stat().st_size
        write_step_summary(
            date_str=date_str,
            changed=False,
            core_rule_count=len(core_rule_lines),
            sections=sections,
            stats=stats,
            mvt_raw_doms=len(mvt_domains),
            mvt_raw_ips=len(mvt_ips),
            scam_raw_doms=len(scam_domains),
            openphish_raw_doms=len(openphish_domains),
            lpx_bytes=lpx_bytes,
        )
        return 0

    OUTPUT_LIST_PATH.write_text(new_list_text, encoding="utf-8", newline="\n")
    OUTPUT_LPX_PATH.write_text(new_lpx_text, encoding="utf-8", newline="\n")

    mvt_ip_rule_count = sum(1 for r in sections["mvt"] if r.startswith("IP-CIDR,"))
    mvt_domain_rule_count = len(sections["mvt"]) - mvt_ip_rule_count

    manifest = {
        "schema_version": 1,
        "updated_at_cst": datetime.datetime.now(cst_tz).isoformat(timespec="seconds"),
        "date": date_str,
        "core_rules": len(core_rule_lines),
        "auto_synced_rules": sum(len(v) for v in sections.values()),
        "total_standalone_rules": len(expected_list_rules),
        "lpx_bytes": len(new_lpx_text.encode("utf-8")),
        "sources": {
            "mvt": {
                "bundles": len(mvt_bundles),
                "raw_domains": len(mvt_domains),
                "raw_ips": len(mvt_ips),
                "domains": mvt_domain_rule_count,
                "ips": mvt_ip_rule_count,
                "rules": len(sections["mvt"]),
            },
            "scamsniffer": {
                "lookback_days": SCAMSNIFFER_LOOKBACK_DAYS,
                "latest_archive": scam_files[0] if scam_files else None,
                "raw_domains": len(scam_domains),
                "rules": len(sections["scamsniffer"]),
            },
            "openphish": {
                "raw_domains": len(openphish_domains),
                "rules": len(sections["openphish"]),
            },
        },
        "sanitization": stats,
    }
    OUTPUT_MANIFEST_PATH.write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
        newline="\n",
    )

    print(
        f"Synced rules successfully ({date_str}): "
        f"core={len(core_rule_lines)}, "
        f"mvt={len(sections['mvt'])}, "
        f"scamsniffer={len(sections['scamsniffer'])}, "
        f"openphish={len(sections['openphish'])}, "
        f"total={len(expected_list_rules)}, "
        f"lpx_size={manifest['lpx_bytes'] / 1024:.1f} KB"
    )
    print(f"Sanitization stats: {stats}")

    write_step_summary(
        date_str=date_str,
        changed=True,
        core_rule_count=len(core_rule_lines),
        sections=sections,
        stats=stats,
        mvt_raw_doms=len(mvt_domains),
        mvt_raw_ips=len(mvt_ips),
        scam_raw_doms=len(scam_domains),
        openphish_raw_doms=len(openphish_domains),
        lpx_bytes=manifest["lpx_bytes"],
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
