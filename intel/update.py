#!/usr/bin/env python3
"""Download the IP blocklists that mini-edr compares connections with.

Writes one text file per feed next to this script. Run it daily if possible; the
sensor loads new lists by itself. The lists are not part of this project: check each provider's
terms before you share them or use them commercially.
"""
import datetime, ipaddress, json, sys, urllib.request
from pathlib import Path


def lines(text):
    return [l.split()[0] for l in text.splitlines() if l.strip() and not l.startswith("#")]


def spamhaus(text):
    return [r["cidr"] for r in map(json.loads, text.splitlines()) if "cidr" in r]


# file, name, severity, source, URL, parser, fewest entries that look plausible
FEEDS = [
    # Networks run or hijacked by criminals.
    ("spamhaus-drop", "Spamhaus DROP", "high", "https://www.spamhaus.org/blocklists/do-not-route-or-peer/",
     "https://www.spamhaus.org/drop/drop_v4.json", spamhaus, 200),
    # Botnet control servers. Very short at present and rarely updated.
    ("feodo", "abuse.ch Feodo Tracker", "high", "https://feodotracker.abuse.ch/blocklist/",
     "https://feodotracker.abuse.ch/downloads/ipblocklist.txt", lines, 0),
    # Addresses on at least four public lists. Mostly scanners, so an outgoing connection is only a hint.
    ("ipsum", "IPsum level 4", "medium", "https://github.com/stamparm/ipsum",
     "https://raw.githubusercontent.com/stamparm/ipsum/master/levels/4.txt", lines, 500),
]


def main():
    failed = 0
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    for file, name, severity, source, url, parse, least in FEEDS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (compatible; ip-list-update)"})
            with urllib.request.urlopen(req, timeout=30) as r:
                text = r.read(20_000_000).decode("utf-8")
            nets = {ipaddress.ip_network(e, strict=False) for e in parse(text)}
            good = sorted((n for n in nets if n.is_global and not n.is_multicast and n.prefixlen >= 8), key=lambda n: (n.version, n))
            if len(good) < least:
                raise ValueError(f"only {len(good)} entries")
        except Exception as e:  # keep the old file
            print(f"FAILED  {name}: {e}")
            failed += 1
            continue
        out = Path(__file__).with_name(file + ".txt")
        tmp = out.with_suffix(".tmp")
        tmp.write_text(f"# name: {name}\n# severity: {severity}\n# source: {source}\n# fetched: {today}\n"
                       + "".join(f"{n.network_address if n.num_addresses == 1 else n}\n" for n in good), encoding="utf-8", newline="\n")
        tmp.chmod(0o644)  # the sensor may not read files of other users
        tmp.replace(out)
        print(f"ok      {name}: {len(good)} entries, {len(nets) - len(good)} dropped")
    return 1 if failed else 0


sys.exit(main())
