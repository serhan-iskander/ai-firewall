"""Auto-configure WireGuard tunnel for AI Firewall."""

import argparse
import subprocess
import sys
import os


CONF_TEMPLATE = """[Interface]
PrivateKey = {private_key}
Address = {address}
DNS = {dns}

[Peer]
PublicKey = {public_key}
AllowedIPs = 0.0.0.0/0
Endpoint = {endpoint}
"""

TUNNEL_NAME = "ai-firewall"
CONF_DIR = r"C:\Program Files\WireGuard\Data\Configurations"


def install_tunnel(conf_path: str):
    """Install and activate the WireGuard tunnel."""
    try:
        # Install the tunnel
        result = subprocess.run(
            ["wireguard", "/installtunnelservice", conf_path],
            capture_output=True, text=True
        )
        if result.returncode == 0:
            print(f"WireGuard tunnel '{TUNNEL_NAME}' activated.")
        else:
            # Try with wg-quick if wireguard CLI fails
            print(f"wireguard CLI: {result.stderr.strip()}")
            print("Trying alternative method...")
            subprocess.run(
                ["wg-quick", "up", conf_path],
                capture_output=True, text=True
            )
    except FileNotFoundError:
        print("Error: WireGuard is not installed.")
        print("Install it from: https://www.wireguard.com/install/")
        sys.exit(1)


def remove_tunnel():
    """Deactivate and remove the WireGuard tunnel."""
    try:
        result = subprocess.run(
            ["wireguard", "/uninstalltunnelservice", TUNNEL_NAME],
            capture_output=True, text=True
        )
        if result.returncode == 0:
            print(f"WireGuard tunnel '{TUNNEL_NAME}' deactivated.")
        else:
            print(f"Error: {result.stderr.strip()}")
    except FileNotFoundError:
        print("Error: WireGuard is not installed.")
        sys.exit(1)


def main():
    parser = argparse.ArgumentParser(description="WireGuard tunnel setup for AI Firewall")
    sub = parser.add_subparsers(dest="command", required=True)

    up_parser = sub.add_parser("up", help="Activate the AI Firewall WireGuard tunnel")
    up_parser.add_argument("--private-key", required=True, help="WireGuard private key (from mitmproxy output)")
    up_parser.add_argument("--public-key", required=True, help="WireGuard public key (from mitmproxy output)")
    up_parser.add_argument("--endpoint", default="127.0.0.1:8080", help="mitmproxy endpoint")
    up_parser.add_argument("--address", default="10.0.0.1/32", help="Tunnel address")
    up_parser.add_argument("--dns", default="10.0.0.53", help="DNS server")

    sub.add_parser("down", help="Deactivate the AI Firewall WireGuard tunnel")

    args = parser.parse_args()

    if args.command == "up":
        conf_content = CONF_TEMPLATE.format(
            private_key=args.private_key,
            address=args.address,
            dns=args.dns,
            public_key=args.public_key,
            endpoint=args.endpoint,
        )
        conf_path = os.path.join(os.environ.get("TEMP", "."), f"{TUNNEL_NAME}.conf")
        with open(conf_path, "w") as f:
            f.write(conf_content)
        print(f"Config written to: {conf_path}")
        install_tunnel(conf_path)

    elif args.command == "down":
        remove_tunnel()


if __name__ == "__main__":
    main()
