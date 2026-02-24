"""Install mitmproxy CA certificate into Windows trust store."""

import ctypes
import os
import subprocess
import sys


def is_admin() -> bool:
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def get_cert_path() -> str:
    return os.path.join(os.path.expanduser("~"), ".mitmproxy", "mitmproxy-ca-cert.cer")


def main():
    cert_path = get_cert_path()

    if not os.path.exists(cert_path):
        print("mitmproxy CA certificate not found at:")
        print(f"  {cert_path}")
        print()
        print("To generate it, run mitmproxy once:")
        print("  mitmdump --listen-port 8080 --set confdir=~/.mitmproxy")
        print("Then re-run this script.")
        sys.exit(1)

    print(f"Found certificate: {cert_path}")

    if not is_admin():
        print("Error: This script must be run as Administrator.")
        print("Right-click your terminal and select 'Run as administrator'.")
        sys.exit(1)

    print("Installing certificate into Windows Root trust store...")
    try:
        result = subprocess.run(
            ["certutil", "-addstore", "root", cert_path],
            capture_output=True,
            text=True,
        )
        if result.returncode == 0:
            print("Certificate installed successfully.")
            print(result.stdout)
        else:
            print("Certificate installation failed.")
            print(result.stderr)
            sys.exit(1)
    except FileNotFoundError:
        print("Error: certutil not found. Ensure you are running on Windows.")
        sys.exit(1)
    except Exception as e:
        print(f"Error: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
