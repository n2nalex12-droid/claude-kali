#!/usr/bin/env python3
"""
WebSentry v2.0 - 53-tool modular web vulnerability & bug-bounty toolkit.

AUTHORIZED USE ONLY. Scanning systems you do not own or lack written
permission to test is illegal (CFAA, IT Act 2000 Sec 43/66, CMA 1990, EU NIS2).
The --authorized flag is mandatory.

Usage:
  python3 websentry.py --list
  python3 websentry.py https://target --authorized
  python3 websentry.py https://target --authorized --tools injection,api
  python3 websentry.py https://target --authorized --tools sqli-error,xss-reflected
  python3 websentry.py https://target --authorized --all --report report.json
"""
from __future__ import annotations

import argparse
import os
import sys
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from core.base import ScanContext, ToolRegistry          # noqa: E402
from core.report import Report                          # noqa: E402
from tools import (recon, discovery, injection, auth,   # noqa: F401,E402
                   api, cms, network)

BANNER = r"""
 ____        _      ____            _   _
/ ___| _   _| |__  / ___|  ___ _ __| |_(_) ___  _ __
\___ \| | | | '_ \ \___ \ / _ \ '__| __| |/ _ \| '_ \
 ___) | |_| | |_) | ___) |  __/ |  | |_| | (_) | | | |
|____/ \__,_|_.__/ |____/ \___|_|   \__|_|\___/|_| |_|
 v2.0 - 53 modular tools | authorized use only
"""

CATEGORY_ORDER = ["recon", "discovery", "injection", "auth", "api", "cms", "network"]


def parse_args(argv):
    p = argparse.ArgumentParser(
        prog="websentry",
        description="WebSentry - modular web vulnerability toolkit (53 tools).")
    p.add_argument("target", nargs="?", help="http(s)://host[:port][/path]")
    p.add_argument("--authorized", action="store_true",
                   help="confirm you have WRITTEN permission to test this target")
    p.add_argument("--tools", default="all",
                   help="'all', category names (recon,discovery,...) or tool names, comma-separated")
    p.add_argument("--exclude", default="", help="tool names to skip (comma-separated)")
    p.add_argument("--list", "--list-tools", dest="list_tools", action="store_true",
                   help="list every tool and exit")
    p.add_argument("--report", default="", help="write a JSON report to this path")
    p.add_argument("--timeout", type=int, default=8, help="per-request timeout (s)")
    p.add_argument("--delay", type=float, default=0.15,
                   help="seconds between requests (rate limit)")
    p.add_argument("--threads", type=int, default=8, help="concurrency for scans")
    p.add_argument("--max-params", type=int, default=12,
                   help="max parameters tested per injection tool")
    p.add_argument("--wordlists", default="",
                   help="directory with custom wordlist .txt files")
    p.add_argument("--user-agent", default="", help="custom User-Agent")
    p.add_argument("--header", action="append", default=[],
                   help="extra header 'Name: value' (repeatable)")
    p.add_argument("--verbose", "-v", action="store_true")
    return p.parse_args(argv)


def print_tools():
    cats = ToolRegistry.by_category()
    total = len(ToolRegistry.all())
    print(f" {total} tools available:\n")
    idx = 0
    for cat in CATEGORY_ORDER:
        if cat not in cats:
            continue
        print(f" [{cat.upper()}]")
        for cls in sorted(cats[cat], key=lambda c: c.name):
            idx += 1
            print(f"  {idx:>2}. {cls.name:<22} {cls.description}")
        print()


def select_tools(spec, exclude):
    reg = ToolRegistry.all()
    cats = ToolRegistry.by_category()
    ex = {e.strip().lower() for e in exclude.split(",") if e.strip()}
    chosen, unknown = [], []
    if spec.strip().lower() in ("all", "*"):
        chosen = list(reg.values())
    else:
        seen = set()
        for token in [t.strip() for t in spec.split(",") if t.strip()]:
            tl = token.lower()
            if tl in cats:
                for cls in cats[tl]:
                    if cls.name not in seen:
                        seen.add(cls.name)
                        chosen.append(cls)
            elif tl in reg:
                if tl not in seen:
                    seen.add(tl)
                    chosen.append(reg[tl])
            else:
                unknown.append(token)
    for token in unknown:
        print(f"[!] unknown tool/category: {token}")
    return [c for c in chosen if c.name.lower() not in ex]


def main(argv=None):
    args = parse_args(argv if argv is not None else sys.argv[1:])
    print(BANNER)
    if args.list_tools:
        print_tools()
        return 0
    if not args.target:
        print("error: a target is required (or use --list)")
        return 2
    if not args.authorized:
        print("SAFETY STOP: you must pass --authorized to confirm you have")
        print("WRITTEN permission to test this target. Unauthorized scanning is illegal.")
        return 2
    headers = {}
    for h in args.header:
        if ":" in h:
            k, v = h.split(":", 1)
            headers[k.strip()] = v.strip()

    ctx = ScanContext(args.target, timeout=args.timeout, delay=args.delay,
                      threads=args.threads,
                      user_agent=args.user_agent or None,
                      extra_headers=headers or None, verbose=args.verbose,
                      options={"wordlists_dir": args.wordlists,
                               "max_params": args.max_params})
    selected = select_tools(args.tools, args.exclude)
    if not selected:
        print("error: no tools matched your selection")
        return 2

    print(f"[*] Target        : {ctx.target}")
    print(f"[*] Tools selected: {len(selected)}/{len(ToolRegistry.all())}")
    print(f"[*] Rate limit    : {ctx.delay}s between requests")
    print("-" * 66)

    report = Report(ctx, [c.name for c in selected])
    for cls in selected:
        print(f"[*] {cls.name:<22} ({cls.category}) - {cls.description[:58]}")
        tool = cls(ctx)
        t0 = time.time()
        try:
            tool.run()
        except KeyboardInterrupt:
            print("\n[!] interrupted by user")
            raise
        except Exception as e:
            tool.add("info", "Tool error", f"{cls.name} crashed: {e}")
            if args.verbose:
                traceback.print_exc()
        report.merge(cls.name, tool.findings)
        print(f"    -> {len(tool.findings)} finding(s) in {time.time() - t0:.1f}s")

    report.dedupe()
    report.print_console()
    if args.report:
        path = report.save_json(args.report)
        print(f"[*] JSON report saved: {os.path.abspath(path)}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] scan aborted by user")
        sys.exit(130)
