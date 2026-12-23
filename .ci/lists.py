#!/usr/bin/env python3
"""Download plan and build of every text list published in the sources branch."""
import argparse
import gzip
import ipaddress
import json
from pathlib import Path
import sys
import tarfile
from urllib.parse import urlsplit

import optimize

GITHUB = "https://raw.githubusercontent.com/"
ALLOW = GITHUB + "itdoginfo/allow-domains/main/"
DAVOYAN = GITHUB + "Davoyan/xray-routing/main/"
DAVOYAN_MIHOMO = GITHUB + "Davoyan/mihomo-rule-sets/main/domains/"
REFILTER = GITHUB + "1andrevich/Re-filter-lists/main/"

# Category: (URL, reader, minimum number of published rules).
# Minimums are about half of the size in December 2026: a truncated upstream must stop
# the build, not replace a good list. Lower one if upstream shrinks on purpose.
GEOSITE = {
    "refilter": (REFILTER + "domains_all.lst", "clean", 35_000),
    "refilter-community": (REFILTER + "community.lst", "clean", 300),
    "russia-inside": (ALLOW + "Russia/inside-raw.lst", "clean", 500),
    "google-ai": (ALLOW + "Services/google_ai.lst", "clean", 1),
    "allow-anime": (ALLOW + "Categories/anime.lst", "clean", 1),
    "allow-block": (ALLOW + "Categories/block.lst", "clean", 1),
    "allow-geoblock": (ALLOW + "Categories/geoblock.lst", "clean", 1),
    "allow-news": (ALLOW + "Categories/news.lst", "clean", 1),
    "allow-porn": (ALLOW + "Categories/porn.lst", "clean", 1),
    "allow-discord": (ALLOW + "Services/discord.lst", "clean", 1),
    "allow-hdrezka": (ALLOW + "Services/hdrezka.lst", "clean", 1),
    "allow-meta": (ALLOW + "Services/meta.lst", "clean", 1),
    "allow-tiktok": (ALLOW + "Services/tiktok.lst", "clean", 1),
    "allow-twitter": (ALLOW + "Services/twitter.lst", "clean", 1),
    "allow-youtube": (ALLOW + "Services/youtube.lst", "clean", 1),
    # Davoyan names stay separate from the v2fly categories.
    "davoyan-banned": (DAVOYAN + "domains/banned.txt", "xray", 1_800),
    "davoyan-category-ru": (DAVOYAN + "domains/category-ru.txt", "xray", 500),
    "wl": (DAVOYAN + "domains/wl-ru.txt", "xray", 200),
    "additional-telegram-domains": (DAVOYAN_MIHOMO + "additional-telegram-domains.yaml", "mihomo", 1),
    "oisd-big": (GITHUB + "sjhgvr/oisd/main/domainswild2_big.txt", "clean", 100_000),
    "oisd-small": (GITHUB + "sjhgvr/oisd/main/domainswild2_small.txt", "clean", 30_000),
    "tif-full": (GITHUB + "hagezi/dns-blocklists/main/wildcard/tif-onlydomains.txt", "clean", 400_000),
}
GEOIP = {
    "refilter": (REFILTER + "ipsum.lst", "text", 12_000),
    "refilter-community": (REFILTER + "community_ips.lst", "text", 1),
    "davoyan-ru": (DAVOYAN + "ips/ru.txt", "text", 7_000),
    "davoyan-apple": (DAVOYAN + "ips/apple.txt", "text", 1),
    "wl": (DAVOYAN + "ips/wl-ru.txt", "text", 40),
    "private": (GITHUB + "v2fly/geoip/release/text/private.txt", "text", 1),
    "additional-telegram-ips": (DAVOYAN_MIHOMO + "additional-telegram-ips.yaml", "mihomo", 1),
    "discord-voice": (GITHUB + "legiz-ru/sb-rule-sets/main/discord-voice-ip-list.json", "sing-box", 1),
    "abuse": ("https://www.spamhaus.org/drop/drop_v4.json", "spamhaus", 800),
}
# Announce URLs of live public trackers, for torrent-trackers.
TRACKERS = {
    "newtrackon": "https://newtrackon.com/api/live",
    "ngosang": GITHUB + "ngosang/trackerslist/master/trackers_all.txt",
}
ASN = "https://github.com/ipverse/as-ip-blocks/releases/latest/download/as-ip-blocks.tar.gz"
MIN_ASNS = 10_000

MIHOMO_KINDS = {"DOMAIN": "full", "DOMAIN-SUFFIX": "domain", "DOMAIN-KEYWORD": "keyword"}


def downloads():
    for name, (url, *_) in GEOSITE.items():
        yield f"geosite-{name}", url
    for name, (url, *_) in GEOIP.items():
        yield f"geoip-{name}", url
    for name, url in TRACKERS.items():
        yield f"trackers-{name}", url
    yield "asn.tar.gz", ASN


def mihomo_entries(path):
    """Yield (type, value) from a classical Mihomo rule-provider."""
    for line in optimize.clean_lines(path):
        if line.startswith("- "):
            kind, _, value = line[2:].strip().partition(",")
            yield kind, value.partition(",")[0].strip()


def mihomo_rules(path):
    for kind, value in mihomo_entries(path):
        name = value if kind == "DOMAIN-KEYWORD" else optimize.normalize_domain(value)
        if kind not in MIHOMO_KINDS or not name:
            raise ValueError(f"{path}: unsupported rule: {kind},{value}")
        yield MIHOMO_KINDS[kind], name


def mihomo_ips(path):
    return (value for kind, value in mihomo_entries(path) if kind == "IP-CIDR")


def sing_box_ips(path):
    return (cidr for rule in json.loads(path.read_bytes())["rules"] for cidr in rule.get("ip_cidr", ()))


def spamhaus_ips(path):
    entries = map(json.loads, path.read_text().splitlines())  # JSON Lines; the last one is metadata
    return (entry["cidr"] for entry in entries if "cidr" in entry)


RULE_READERS = {"clean": optimize.clean_rules, "xray": optimize.xray_rules, "mihomo": mihomo_rules}
IP_READERS = {"text": optimize.clean_lines, "mihomo": mihomo_ips, "sing-box": sing_box_ips, "spamhaus": spamhaus_ips}


def tracker_rules(path):
    for url in optimize.clean_lines(path):
        host = urlsplit(url).hostname
        if not host:
            raise ValueError(f"{path}: bad tracker URL: {url!r}")
        try:
            ipaddress.ip_address(host)  # a bare IP is not a domain rule
        except ValueError:
            if name := optimize.normalize_domain(host):
                yield "full", name


def check_size(path, minimum):
    with path.open("rb") as file:
        count = sum(1 for _ in file)
    if count < minimum:
        raise ValueError(f"{path.name}: {count} entries, expected at least {minimum}")


def custom_lists(data, out):
    """Yield (input, output) for local lists; the same name replaces a category."""
    for src in sorted(path for path in data.rglob("*") if path.is_file()):
        dst = out / f"{src.relative_to(data)}.list"
        dst.parent.mkdir(parents=True, exist_ok=True)
        yield src, dst


def build_geosite(inputs, data, out):
    out.mkdir(parents=True)
    community = [path for path in (inputs / "community/data").rglob("*") if path.is_file()]
    if len({path.name for path in community}) != len(community) or not community:
        raise ValueError("v2fly lists are missing or have colliding names")
    for src in community:
        optimize.write_rules(out / f"{src.name}.list", optimize.xray_rules(src))
    for name, (_, reader, minimum) in GEOSITE.items():
        dst = out / f"{name}.list"
        optimize.write_rules(dst, RULE_READERS[reader](inputs / f"geosite-{name}"))
        check_size(dst, minimum)

    def combine(name, *parts):
        optimize.write_rules(out / f"{name}.list", (rule for part in parts for rule in part))

    def published(name):
        return optimize.xray_rules(out / f"{name}.list")

    combine("abuse-full", published("oisd-big"), published("tif-full"))
    for src, dst in custom_lists(data / "geosite", out):
        optimize.write_rules(dst, optimize.clean_rules(src))
    trackers = {name: list(published(name)) for name in ("category-public-tracker", "torrent-extra")}
    trackers |= {name: list(tracker_rules(inputs / f"trackers-{name}")) for name in TRACKERS}
    if empty := [name for name, rules in trackers.items() if not rules]:
        raise ValueError(f"torrent-trackers: no rules from {', '.join(empty)}")
    combine("torrent-trackers", *trackers.values())


def build_geoip(inputs, data, out):
    out.mkdir(parents=True)

    def write(dst, lines, label):
        # Only the private category keeps IPv6.
        optimize.write_networks(dst, optimize.read_networks(lines, label), ipv6=dst == out / "private.list")

    texts = sorted((inputs / "loyalsoldier/text").glob("*.txt"))
    if not texts:
        raise ValueError("Loyalsoldier lists are missing")
    for src in texts:
        write(out / f"{src.stem}.list", optimize.clean_lines(src), src)
    for name, (_, reader, minimum) in GEOIP.items():
        src, dst = inputs / f"geoip-{name}", out / f"{name}.list"
        write(dst, IP_READERS[reader](src), src)
        check_size(dst, minimum)
    for src, dst in custom_lists(data / "geoip", out):
        write(dst, optimize.clean_lines(src), src)


def build_asn(archive, out, minimum=MIN_ASNS):
    """Write out/<ASN div 1000>/as<ASN>.list for every network with IPv4 prefixes."""
    out.mkdir(parents=True)
    seen = set()
    written = 0
    with gzip.open(archive) as compressed:
        with tarfile.open(fileobj=compressed, mode="r|", stream=True) as members:
            for member in members:
                if not member.isfile() or member.name.rsplit("/", 1)[-1] != "aggregated.json":
                    continue
                entry = json.load(members.extractfile(member))
                asn = entry["asn"]
                if type(asn) is not int or not 1 <= asn <= 4294967295 or asn in seen:
                    raise ValueError(f"invalid or duplicate ASN in {member.name}: {asn!r}")
                seen.add(asn)
                prefixes = entry["prefixes"]["ipv4"]
                if not isinstance(prefixes, list) or not all(isinstance(text, str) and "/" in text for text in prefixes):
                    raise ValueError(f"invalid IPv4 prefixes in {member.name}")
                if not prefixes:
                    continue
                directory = out / str(asn // 1000)  # keeps directories under 1000 files
                directory.mkdir(exist_ok=True)
                optimize.write_networks(directory / f"as{asn}.list", map(ipaddress.IPv4Network, prefixes))
                written += 1
        # tarfile stops at its end marker; reading on makes gzip verify its checksum.
        while compressed.read(1 << 20):
            pass
    if written < minimum:
        raise ValueError(f"incomplete ASN archive: {written} IPv4 lists, expected at least {minimum}")
    print(f"ASN: {len(seen)} networks, {written} IPv4 lists")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    urls = commands.add_parser("urls", help='print NUL-separated "-o", path, URL for xargs curl')
    urls.add_argument("inputs", type=Path)
    build = commands.add_parser("build", help="write geosite/, geoip/ and asn/ into a new directory")
    build.add_argument("inputs", type=Path)
    build.add_argument("data", type=Path)
    build.add_argument("out", type=Path)
    args = parser.parse_args()
    if args.command == "urls":
        for name, url in downloads():
            print("-o", args.inputs / name, url, sep="\0", end="\0")
        return
    build_geosite(args.inputs, args.data, args.out / "geosite")
    build_geoip(args.inputs, args.data, args.out / "geoip")
    build_asn(args.inputs / "asn.tar.gz", args.out / "asn")


if __name__ == "__main__":
    sys.exit(main())
