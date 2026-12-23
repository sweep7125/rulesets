#!/usr/bin/env python3
"""Normalize domain and IP lists: validate, drop covered entries, sort."""
import argparse
import ipaddress
import os
import re
import sys
import unicodedata

INVISIBLE = re.compile(r"[\u200B\u200C\u200D\u2060\ufeff]")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
CLEAN_PREFIX = re.compile(r"(?:\*?\.)+")
IP_RANGE = re.compile(r"([^-\s]+)\s*-\s*(\S+)")
INCLUDE_NAME = re.compile(r"[a-z0-9!-]+(?:\.list)?")
ATTRIBUTE = re.compile(r"[a-z0-9!]+")


def clean_lines(path):
    """Yield non-empty lines without comments."""
    with open(path, encoding="utf-8", errors="ignore") as file:
        for raw in file:
            line = raw.partition("#")[0].strip()
            if line:
                yield line


def write_lines(path, lines):
    with open(path, "w", encoding="utf-8") as file:
        file.writelines(f"{line}\n" for line in lines)


def report_skipped(path, skipped):
    if skipped:
        print(f"{path}: skipped {len(skipped)} invalid entries, first: {skipped[0]!r}", file=sys.stderr)


# Domains. A rule is (kind, value), kind is one of full, domain, keyword, regexp.

def normalize_domain(text):
    """Return a lowercase ASCII hostname, or "" if it is not one."""
    name = text.strip()
    if not name.isascii():
        name = INVISIBLE.sub("", unicodedata.normalize("NFC", name)).strip()
    # Deleting inner whitespace would glue an error page or two names into one domain.
    if any(char.isspace() for char in name):
        return ""
    name = name.lower().strip(".")
    if not name.isascii():
        try:
            name = name.encode("idna").decode("ascii")
        except UnicodeError:
            return ""
    if len(name) > 253 or not all(map(LABEL.fullmatch, name.split("."))):
        return ""
    return name


def clean_rules(path, kind="domain"):
    """Read one domain per line; a leading "*." or "." is ignored."""
    skipped = []
    for line in clean_lines(path):
        name = normalize_domain(CLEAN_PREFIX.sub("", line, count=1) if line[0] in "*." else line)
        if name:
            yield kind, name
        else:
            skipped.append(line)
    report_skipped(path, skipped)


def parse_include(text):
    name, *selectors = text.lower().split() or [""]
    if INCLUDE_NAME.fullmatch(name) is None:
        raise ValueError(f"invalid include path: {text!r}")
    required, excluded = set(), set()
    for selector in selectors:
        if not selector.startswith("@"):
            raise ValueError(f"unsupported include selector: {selector!r}")
        attribute = selector[1:].removeprefix("-")
        if ATTRIBUTE.fullmatch(attribute) is None:
            raise ValueError(f"invalid include attribute: {selector!r}")
        (excluded if selector.startswith("@-") else required).add(attribute)
    return name, required, excluded


def attributed_lines(path, active, root):
    """Yield (rule text, attributes), following includes inside root."""
    path = os.path.realpath(path)
    if os.path.commonpath((root, path)) != root:
        raise ValueError(f"include path escapes source directory: {path}")
    if path in active:
        raise ValueError(f"include cycle: {path}")
    for line in clean_lines(path):
        if line.lower().startswith("include:"):
            name, required, excluded = parse_include(line[len("include:"):])
            # Filter raw entries, never the pruned result that has lost its attributes.
            for rule, attributes in attributed_lines(os.path.join(root, name), active | {path}, root):
                if required <= attributes and not excluded & attributes:
                    yield rule, attributes
            continue
        attributes = set()
        if "@" in line or "&" in line:
            line, *tokens = line.split()
            for token in tokens:
                if not token.startswith("@") or ATTRIBUTE.fullmatch(token[1:].lower()) is None:
                    raise ValueError(f"unsupported rule attribute: {token!r}")
                attributes.add(token[1:].lower())
        yield line, attributes


def xray_rules(path):
    """Read a v2fly-style list; attributes only select includes and are not kept."""
    skipped = []
    for line, _ in attributed_lines(path, frozenset(), os.path.dirname(os.path.realpath(path))):
        kind, separator, value = line.partition(":")
        kind, value = (kind.lower(), value) if separator else ("domain", line)
        if kind in ("full", "domain"):
            value = normalize_domain(value)
        elif kind not in ("keyword", "regexp"):
            raise ValueError(f"{path}: unknown rule type: {line!r}")
        if value:
            yield kind, value
        else:
            skipped.append(line)
    report_skipped(path, skipped)


def prune_rules(rules):
    """Group rules by kind, without domains already covered by a parent domain.

    Keywords and regexps never remove domains here: readers of the text lists may
    use only some of the kinds.
    """
    groups = {"full": set(), "domain": set(), "keyword": set(), "regexp": set()}
    for kind, value in rules:
        groups[kind].add(value)
    domains = groups["domain"]

    def has_parent(name):
        dot = name.find(".")
        while dot != -1:
            if name[dot + 1:] in domains:
                return True
            dot = name.find(".", dot + 1)
        return False

    groups["full"] = {name for name in groups["full"] if name not in domains and not has_parent(name)}
    groups["domain"] = {name for name in domains if not has_parent(name)}
    return groups


def write_rules(path, rules):
    write_lines(path, (
        f"{kind}:{value}"
        for kind, values in prune_rules(rules).items()
        for value in sorted(values, key=lambda value: (value.count("."), value))))


# IP networks.

def parse_networks(text):
    """Parse an address, a CIDR (host bits allowed) or a "first - last" range."""
    if match := IP_RANGE.fullmatch(text):
        first, last = sorted(map(ipaddress.ip_address, match.groups()))
        return ipaddress.summarize_address_range(first, last)
    return [ipaddress.ip_network(text, strict=False)]


def read_networks(lines, label):
    skipped = []
    for line in lines:
        try:
            yield from parse_networks(line)
        except (TypeError, ValueError):  # TypeError: a range that mixes IPv4 and IPv6
            skipped.append(line)
    report_skipped(label, skipped)


def write_networks(path, networks, *, ipv6=False):
    by_version = {4: [], 6: []}
    for network in networks:
        by_version[network.version].append(network)
    write_lines(path, (
        network
        for version in ((4, 6) if ipv6 else (4,))
        for network in sorted(ipaddress.collapse_addresses(by_version[version]),
                              key=lambda network: (network.prefixlen, network.network_address))))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("clean", "xray", "ips"),
                        help="clean: one domain per line; xray: typed rules with include:; "
                             "ips: addresses, CIDRs, ranges")
    parser.add_argument("src")
    parser.add_argument("dst")
    args = parser.parse_args()
    if args.mode == "ips":
        write_networks(args.dst, read_networks(clean_lines(args.src), args.src), ipv6=True)
    else:
        write_rules(args.dst, (clean_rules if args.mode == "clean" else xray_rules)(args.src))


if __name__ == "__main__":
    main()
