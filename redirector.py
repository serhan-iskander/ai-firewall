"""
Auto-configure system to route only OpenAI/ChatGPT traffic through the AI Firewall.

Uses a PAC (Proxy Auto-Config) file so that:
- OpenAI/ChatGPT traffic -> mitmproxy (127.0.0.1:8080)
- Everything else -> DIRECT (no proxy)

This works for ALL apps that respect system proxy settings (browsers, curl, Python, etc.)
Must run as Administrator to modify registry.
"""

import argparse
import ctypes
import http.server
import logging
import os
import sys
import threading
import winreg

logger = logging.getLogger(__name__)

REGISTRY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
PAC_FILE = os.path.join(os.path.dirname(__file__), "proxy.pac")


def is_admin() -> bool:
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def enable_pac(pac_url: str):
    """Set Windows to use a PAC file for proxy auto-configuration."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REGISTRY_PATH, 0, winreg.KEY_SET_VALUE) as key:
            # Disable manual proxy
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
            # Enable auto-config with PAC URL
            winreg.SetValueEx(key, "AutoConfigURL", 0, winreg.REG_SZ, pac_url)
        print(f"System proxy set to PAC: {pac_url}")
        print("Only OpenAI/ChatGPT traffic will be proxied.")
    except OSError as e:
        print(f"Error setting PAC: {e}")
        sys.exit(1)


def disable_pac():
    """Remove PAC auto-config and restore direct connection."""
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REGISTRY_PATH, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
            try:
                winreg.DeleteValue(key, "AutoConfigURL")
            except FileNotFoundError:
                pass
        print("PAC proxy removed. Direct connection restored.")
    except OSError as e:
        print(f"Error: {e}")
        sys.exit(1)


def serve_pac(port: int = 8081):
    """Serve the PAC file over HTTP so Windows can fetch it."""
    pac_dir = os.path.dirname(PAC_FILE)

    class PACHandler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **kw):
            super().__init__(*a, directory=pac_dir, **kw)

        def do_GET(self):
            if self.path == "/" or self.path == "/proxy.pac":
                self.send_response(200)
                self.send_header("Content-Type", "application/x-ns-proxy-autoconfig")
                self.end_headers()
                with open(PAC_FILE, "rb") as f:
                    self.wfile.write(f.read())
            else:
                self.send_response(404)
                self.end_headers()

        def log_message(self, format, *a):
            pass  # Suppress request logs

    server = http.server.HTTPServer(("127.0.0.1", port), PACHandler)
    logger.info("PAC server listening on http://127.0.0.1:%d/proxy.pac", port)
    server.serve_forever()


def main():
    parser = argparse.ArgumentParser(
        description="Auto-configure selective proxy for AI Firewall"
    )
    sub = parser.add_subparsers(dest="command", required=True)

    enable_parser = sub.add_parser("enable", help="Enable selective proxy via PAC file")
    enable_parser.add_argument("--pac-port", type=int, default=8081, help="Port to serve PAC file")

    sub.add_parser("disable", help="Disable proxy and restore direct connection")

    args = parser.parse_args()

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )

    if args.command == "enable":
        if not os.path.exists(PAC_FILE):
            print(f"Error: PAC file not found: {PAC_FILE}")
            sys.exit(1)

        pac_url = f"http://127.0.0.1:{args.pac_port}/proxy.pac"

        # Start PAC server in background
        pac_thread = threading.Thread(target=serve_pac, args=(args.pac_port,), daemon=True)
        pac_thread.start()

        # Set Windows to use PAC
        enable_pac(pac_url)

        print("\nPAC proxy is active. Press Ctrl+C to disable and exit.")
        try:
            while True:
                import time
                time.sleep(1)
        except KeyboardInterrupt:
            print()
            disable_pac()

    elif args.command == "disable":
        disable_pac()


if __name__ == "__main__":
    main()
