"""Entry point — starts mitmproxy with the AI Firewall addon."""

import asyncio
import logging
import os
import sys

from mitmproxy import options
from mitmproxy.tools.dump import DumpMaster

from config import MAX_CONTENT_LENGTH, parse_args
from firewall_addon import FirewallAddon
from ollama_client import OllamaClient
from rules import RulesManager

BANNER = """\
===============================================
       AI FIREWALL FOR CHATGPT / OPENAI
===============================================
  Mode:       {mode}
  Proxy:      127.0.0.1:{port}
  Model:      {model}
  Rules:      {rules} ({rule_count} active)
  Fail mode:  {fail_mode}
  Dry run:    {dry_run}
  Responses:  {inspect_responses}
===============================================
  Listening... Press Ctrl+C to stop.
===============================================
"""


def main():
    args = parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )

    # Resolve rules path relative to script directory
    rules_path = args.rules
    if not os.path.isabs(rules_path):
        rules_path = os.path.join(os.path.dirname(__file__), rules_path)

    rules_manager = RulesManager(rules_path)
    ollama_client = OllamaClient(
        base_url=args.ollama_url,
        model=args.model,
        timeout=args.timeout,
        fail_mode=args.fail_mode,
        max_content_length=MAX_CONTENT_LENGTH,
    )
    addon = FirewallAddon(rules_manager, ollama_client, args)

    active_rules = rules_manager.get_matching_rules("*", "outbound")
    print(
        BANNER.format(
            mode=args.mode,
            port=args.port,
            model=args.model,
            rules=rules_path,
            rule_count=len(active_rules),
            fail_mode=args.fail_mode,
            dry_run="YES" if args.dry_run else "no",
            inspect_responses="YES" if args.inspect_responses else "no",
        )
    )

    opts = options.Options(listen_host="127.0.0.1", listen_port=args.port)

    # Set interception mode
    if args.mode == "wireguard":
        opts.mode = ["wireguard"]
    elif args.mode == "local":
        if args.local_apps:
            apps = [a.strip() for a in args.local_apps.split(",")]
            opts.mode = [f"local:{app}" for app in apps]
        else:
            opts.mode = ["local"]
        # Disable HTTP/3 (QUIC/UDP) — crashes mitmproxy in local mode
        opts.http3 = False
    # default "proxy" mode needs no special mode setting

    async def run():
        master = DumpMaster(opts)
        master.addons.add(addon)
        try:
            await master.run()
        except KeyboardInterrupt:
            master.shutdown()

    try:
        asyncio.run(run())
    except KeyboardInterrupt:
        pass

    print("\nAI Firewall stopped.")


if __name__ == "__main__":
    main()
