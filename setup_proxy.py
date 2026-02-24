"""Enable/disable Windows system proxy via registry."""

import argparse
import sys
import winreg

REGISTRY_PATH = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"


def get_proxy_status():
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REGISTRY_PATH) as key:
            enabled, _ = winreg.QueryValueEx(key, "ProxyEnable")
            try:
                server, _ = winreg.QueryValueEx(key, "ProxyServer")
            except FileNotFoundError:
                server = "(not set)"
            return bool(enabled), server
    except OSError as e:
        print(f"Error reading registry: {e}")
        return False, "(error)"


def enable_proxy(port: int):
    proxy_server = f"127.0.0.1:{port}"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REGISTRY_PATH, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(key, "ProxyServer", 0, winreg.REG_SZ, proxy_server)
        print(f"System proxy ENABLED: {proxy_server}")
    except PermissionError:
        print("Error: Permission denied. Try running as administrator.")
        sys.exit(1)
    except OSError as e:
        print(f"Error setting proxy: {e}")
        sys.exit(1)

    enabled, server = get_proxy_status()
    print(f"Current status: {'enabled' if enabled else 'disabled'}, server: {server}")


def disable_proxy():
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REGISTRY_PATH, 0, winreg.KEY_SET_VALUE) as key:
            winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, 0)
        print("System proxy DISABLED.")
    except PermissionError:
        print("Error: Permission denied. Try running as administrator.")
        sys.exit(1)
    except OSError as e:
        print(f"Error disabling proxy: {e}")
        sys.exit(1)

    enabled, server = get_proxy_status()
    print(f"Current status: {'enabled' if enabled else 'disabled'}, server: {server}")


def main():
    parser = argparse.ArgumentParser(description="Windows system proxy configuration")
    sub = parser.add_subparsers(dest="command", required=True)

    enable_parser = sub.add_parser("enable", help="Enable system proxy")
    enable_parser.add_argument("--port", type=int, default=8080, help="Proxy port (default: 8080)")

    sub.add_parser("disable", help="Disable system proxy")
    sub.add_parser("status", help="Show current proxy status")

    args = parser.parse_args()

    if args.command == "enable":
        enable_proxy(args.port)
    elif args.command == "disable":
        disable_proxy()
    elif args.command == "status":
        enabled, server = get_proxy_status()
        print(f"Proxy: {'enabled' if enabled else 'disabled'}, server: {server}")


if __name__ == "__main__":
    main()
