#!/usr/bin/env python3
"""Build geosite.dat and geoip.dat for each output branch from the text lists."""
import argparse
import hashlib
import ipaddress
from pathlib import Path
import re
import subprocess
import sys


def same(*names):
    return {name: name for name in names}


# Branch -> file -> category in the DAT -> text list.
BRANCHES = {
    "xray-rulesets": {
        "geosite": {
            "category-ru": "davoyan-category-ru",
            "banned": "davoyan-banned",
            **same("wl", "private", "youtube", "torrent-trackers", "refilter", "refilter-community",
                   "russia-inside", "category-ai-!cn", "category-porn", "speedtest", "discord", "telegram",
                   "additional-telegram-domains", "category-ip-geo-detect"),
        },
        "geoip": {
            "ru": "davoyan-ru",
            "apple": "davoyan-apple",
            **same("wl", "private", "discord-voice", "cloudflare", "telegram", "additional-telegram-ips"),
        },
    },
    "server": {
        "geosite": same("oisd-big", "tif-full", "torrent-trackers"),
        "geoip": same("abuse"),
    },
}
KINDS = {"keyword": 0, "regexp": 1, "domain": 2, "full": 3}
VALUES = {"keyword": re.compile(r"[a-z0-9.-]+"), "regexp": re.compile(r"\S+")}
GITHUB_FILE_LIMIT = 100_000_000


def read_list(path):
    lines = path.read_text(encoding="utf-8").splitlines()
    if not lines:
        raise ValueError(f"{path} is empty")
    return lines


def regexp_tail(pattern):
    r"""Return the literal domain that every match ends with: "a.b" for "...\.a\.b$"."""
    # An alternative outside a simple group could end differently.
    if "|" in re.sub(r"\([a-z0-9.|\\-]*\)", "", pattern):
        return ""
    match = re.search(r"((?:\\\.[a-z0-9-]+)+)\$$", pattern)
    return match[1].replace("\\", "")[1:] if match else ""


def drop_covered(rules):
    """Drop rules that another kind of rule in the same category already matches."""
    keywords = []
    for value in sorted({value.lower() for kind, value in rules if kind == "keyword"}, key=len):
        if not any(keyword in value for keyword in keywords):
            keywords.append(value)
    domains = {value for kind, value in rules if kind == "domain"}
    for kind, value in rules:
        if kind == "regexp":
            labels = regexp_tail(value).split(".")
            if any(".".join(labels[i:]) in domains for i in range(len(labels))):
                continue
        elif kind != "keyword" and any(keyword in value for keyword in keywords):
            continue
        elif kind == "keyword" and value not in keywords:
            continue
        yield kind, value


def check_regexps(patterns):
    """Xray compiles patterns with Go; some versions refuse the whole DAT over one bad pattern."""
    if patterns:
        subprocess.run(["go", "run", Path(__file__).with_name("check_regexps.go")],
                       input="\n".join(patterns), text=True, check=True)


# Protobuf wire format of v2ray's GeoSiteList and GeoIPList.

def varint(number):
    encoded = bytearray()
    while number > 127:
        encoded.append(number & 127 | 128)
        number >>= 7
    encoded.append(number)
    return bytes(encoded)


def message(field, content):
    return bytes((field << 3 | 2,)) + varint(len(content)) + content


def geosite_entries(path, regexps):
    rules = []
    for line in read_list(path):
        kind, _, value = line.partition(":")
        if kind == "keyword":
            value = value.lower()
        if kind not in KINDS or kind in VALUES and VALUES[kind].fullmatch(value) is None:
            raise ValueError(f"{path}: rule cannot be written to a DAT: {line!r}")
        rules.append((kind, value))
    for kind, value in sorted(drop_covered(rules)):
        if kind == "regexp":
            regexps.append(value)
        number = KINDS[kind]
        yield (bytes((8, number)) if number else b"") + message(2, value.encode())


def geoip_entries(path):
    networks = map(ipaddress.ip_network, read_list(path))
    for network in sorted(networks, key=lambda network: (network.version, network)):
        if network.version == 6 and network.network_address.ipv4_mapped:
            raise ValueError(f"{path}: IPv4-mapped network: {network}")
        prefix = b"\x10" + varint(network.prefixlen) if network.prefixlen else b""
        yield message(1, network.network_address.packed) + prefix


def encode(categories, entries):
    return b"".join(
        message(1, message(1, category.upper().encode())
                + b"".join(message(2, entry) for entry in entries(categories[category])))
        for category in sorted(categories))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("lists", type=Path, help="directory with geosite/ and geoip/")
    parser.add_argument("out", type=Path, help="gets one directory per branch")
    args = parser.parse_args()
    regexps = []
    readers = {
        "geosite": lambda name: geosite_entries(args.lists / "geosite" / f"{name}.list", regexps),
        "geoip": lambda name: geoip_entries(args.lists / "geoip" / f"{name}.list"),
    }
    for branch, files in BRANCHES.items():
        directory = args.out / branch
        directory.mkdir(parents=True)
        for name, categories in files.items():
            content = encode(categories, readers[name])
            if len(content) >= GITHUB_FILE_LIMIT:
                raise ValueError(f"{branch}/{name}.dat: {len(content)} bytes, GitHub rejects files over 100 MB")
            (directory / f"{name}.dat").write_bytes(content)
            (directory / f"{name}.hash").write_text(hashlib.sha256(content).hexdigest())
            print(f"{branch}/{name}.dat: {len(content)} bytes")
    check_regexps(regexps)


if __name__ == "__main__":
    sys.exit(main())
