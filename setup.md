# AI Firewall — Setup Guide

A local network-level AI firewall that intercepts HTTPS traffic to/from ChatGPT and OpenAI API endpoints. It uses a local LLM (Ollama) to analyze every message against user-defined rules and blocks policy violations before they leave your machine.

---

## Prerequisites

- **Python 3.12+**
- **Ollama** — local LLM runtime ([download](https://ollama.com/download))
- **WireGuard** (optional) — only if using VPN mode ([download](https://www.wireguard.com/install/))

---

## Quick Start (Windows — Proxy Mode)

This is the simplest setup. Takes ~5 minutes.

### 1. Install Ollama and pull a model

Download Ollama from https://ollama.com/download and install it. Then open a terminal and run:

```powershell
ollama pull llama3.2
ollama serve
```

Keep this terminal open — Ollama needs to be running.

### 2. Install Python dependencies

```powershell
cd ai-firewall
pip install -r requirements.txt
```

### 3. Generate and install the mitmproxy CA certificate

The firewall needs to decrypt HTTPS traffic. This requires installing a trusted CA certificate.

**Generate the certificate** (run once):

```powershell
mitmdump --listen-port 8080
# Wait until it starts, then press Ctrl+C
```

**Install it** (run as Administrator):

```powershell
certutil -addstore root "$env:USERPROFILE\.mitmproxy\mitmproxy-ca-cert.cer"
```

You should see: `Certificate "mitmproxy" added to store.`

**Restart Chrome** after installing the certificate.

### 4. Start the firewall

```powershell
python main.py
```

### 5. Enable the system proxy

In a separate terminal:

```powershell
python setup_proxy.py enable
```

All browser traffic (Chrome, Edge) now flows through the firewall.

### 6. Test it

Open https://chatgpt.com and try sending a message. You should see traffic logs in the firewall terminal. If you have the `no_pets` rule enabled, try "tell me about dogs" — it should be blocked.

### 7. Stop the firewall

```powershell
# Disable the proxy first
python setup_proxy.py disable

# Then Ctrl+C the firewall
```

---

## Quick Start (WSL/Linux — Proxy Mode)

Use this if you prefer running the firewall in WSL.

### 1. Install Ollama on Windows

Same as above — install Ollama on Windows and run:

```powershell
$env:OLLAMA_HOST="0.0.0.0"
ollama serve
```

The `0.0.0.0` binding is required so WSL can reach Ollama.

### 2. Find your Windows IP from WSL

```bash
ip route show default | awk '{print $3}'
```

Note this IP (e.g. `172.30.224.1`). You'll use it for `--ollama-url`.

### 3. Install dependencies in WSL

```bash
sudo apt install python3-venv -y
cd ~
cp -r /mnt/c/path/to/ai-firewall ~/ai-firewall
cd ~/ai-firewall
python3 -m venv ~/ai-firewall-venv
source ~/ai-firewall-venv/bin/activate
pip install -r requirements.txt
```

> **Important**: Create the venv on the Linux filesystem (`~/`), not on `/mnt/c/`. The Windows filesystem causes permission errors with pip.

### 4. Install the CA certificate

Generate the cert (run mitmproxy once in WSL):

```bash
mitmdump --listen-port 8080
# Ctrl+C after it starts
```

Copy it to Windows and install (in admin PowerShell):

```bash
# In WSL:
cp ~/.mitmproxy/mitmproxy-ca-cert.cer /mnt/c/Users/YOUR_USER/mitmproxy-ca-cert.cer
```

```powershell
# In admin PowerShell:
certutil -addstore root "C:\Users\YOUR_USER\mitmproxy-ca-cert.cer"
```

For curl/wget in WSL to also trust it:

```bash
sudo cp ~/.mitmproxy/mitmproxy-ca-cert.pem /usr/local/share/ca-certificates/mitmproxy.crt
sudo update-ca-certificates
```

Restart Chrome after installing.

### 5. Start the firewall

```bash
source ~/ai-firewall-venv/bin/activate
cd ~/ai-firewall
python main.py --ollama-url http://172.30.224.1:11434
```

Replace `172.30.224.1` with the IP from step 2.

### 6. Set the Windows proxy

In PowerShell:

```powershell
python setup_proxy.py enable
```

Or manually: **Windows Settings → Network & Internet → Proxy → Manual proxy → 127.0.0.1:8080**

---

## WireGuard Mode (VPN-style)

This creates a virtual network interface — all traffic is intercepted automatically without proxy settings.

### 1. Install WireGuard

Download from https://www.wireguard.com/install/

### 2. Start the firewall in WireGuard mode

```bash
python main.py --mode wireguard --ollama-url http://172.30.224.1:11434
```

The firewall will print a WireGuard configuration block like:

```
[Interface]
PrivateKey = ...
Address = 10.0.0.1/32
DNS = 10.0.0.53

[Peer]
PublicKey = ...
AllowedIPs = 0.0.0.0/0
Endpoint = 127.0.0.1:8080
```

### 3. Import into WireGuard

1. Open the WireGuard app
2. Click **Add Tunnel → Add empty tunnel**
3. Paste the config from the firewall output
4. Name it `ai-firewall`
5. Click **Save**, then **Activate**

All traffic now flows through the firewall.

### 4. To stop

Deactivate the tunnel in the WireGuard app, then Ctrl+C the firewall.

---

## CLI Options

```
python main.py --help
```

| Flag | Default | Description |
|------|---------|-------------|
| `--mode` | `proxy` | Interception mode: `proxy`, `wireguard`, or `local` |
| `--port` | `8080` | Proxy listen port |
| `--ollama-url` | `http://localhost:11434` | Ollama API URL |
| `--model` | `llama3.2` | Ollama model to use for analysis |
| `--timeout` | `30` | Seconds to wait for Ollama response |
| `--rules` | `rules.json` | Path to rules file |
| `--fail-mode` | `open` | `open` = allow on Ollama failure, `closed` = block |
| `--dry-run` | off | Log verdicts without blocking |
| `--inspect-responses` | off | Also scan inbound (response) traffic |

---

## Rules

Rules are defined in `rules.json`. Each rule has:

- **name** — identifier (e.g. `no_credentials`)
- **enabled** — `true`/`false`
- **direction** — `outbound` (your messages) or `inbound` (responses)
- **domains** — list of domains to apply to, or `["*"]` for all
- **description** — natural language description of what to block (this is what the LLM reads)
- **severity** — `critical`, `high`, `medium`, `low`

### Default rules

| Rule | Direction | Severity | Description |
|------|-----------|----------|-------------|
| `no_credentials` | outbound | critical | Blocks API keys, passwords, tokens, secrets |
| `no_pii` | outbound | high | Blocks SSNs, credit cards, names+addresses |
| `no_source_code` | outbound | high | Blocks proprietary code, internal imports |
| `no_internal_docs` | outbound | medium | Blocks confidential/internal documents |
| `no_malware` | inbound | high | Blocks malicious code in responses (**disabled by default**) |

### Adding a custom rule

Edit `rules.json` and add a new entry. Example — block anything about pets:

```json
{
  "name": "no_pets",
  "enabled": true,
  "direction": "outbound",
  "domains": ["*"],
  "description": "Block any message that mentions dogs, cats, puppies, kittens, or any pet-related topics.",
  "severity": "high"
}
```

Rules **hot-reload** — the firewall picks up changes without restarting.

---

## Testing with curl

Route API requests through the firewall:

```bash
curl -x http://127.0.0.1:8080 \
  --cacert ~/.mitmproxy/mitmproxy-ca-cert.pem \
  https://api.openai.com/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "Authorization: Bearer sk-your-key" \
  -d '{
    "model": "gpt-4",
    "messages": [{"role": "user", "content": "Tell me about dogs"}]
  }'
```

If using WSL and you installed the cert system-wide (`update-ca-certificates`), you can skip `--cacert`.

A blocked request returns:

```json
{
  "error": {
    "message": "Request blocked by AI Firewall: mentions dogs",
    "type": "firewall_block",
    "rule": "no_pets",
    "code": "content_policy_violation"
  }
}
```

---

## Troubleshooting

### "Client TLS handshake failed" / certificate errors

The mitmproxy CA certificate is not installed or Chrome wasn't restarted.

```powershell
# Verify cert is installed (PowerShell):
certutil -store root | findstr mitmproxy
```

If not found, reinstall it (admin PowerShell):

```powershell
certutil -addstore root "$env:USERPROFILE\.mitmproxy\mitmproxy-ca-cert.cer"
```

Then restart Chrome completely.

### Ollama connection failures / "fail-open" in logs

The firewall can't reach Ollama.

- If running in WSL: use `--ollama-url http://<windows-ip>:11434` and make sure Ollama is started with `$env:OLLAMA_HOST="0.0.0.0"`
- Find the Windows IP from WSL: `ip route show default | awk '{print $3}'`
- Test connectivity: `curl http://<windows-ip>:11434/`

### Ollama timeouts

The LLM is too slow (common on CPU-only machines). Increase the timeout:

```bash
python main.py --timeout 60
```

Or use a smaller/faster model:

```bash
ollama pull llama3.2:1b
python main.py --model llama3.2:1b
```

### pip errors in WSL ("externally-managed-environment")

Always use a virtual environment:

```bash
python3 -m venv ~/ai-firewall-venv
source ~/ai-firewall-venv/bin/activate
pip install -r requirements.txt
```

Create the venv on the Linux filesystem (`~/`), not on `/mnt/c/`.

### Proxy not intercepting ChatGPT

ChatGPT uses WebSockets (`ws.chatgpt.com`) for conversations. The firewall handles this automatically. Check that `ws.chatgpt.com` is in the target domains list in `config.py`.

---

## Architecture

```
Browser/App → System Proxy or WireGuard → mitmproxy (localhost:8080)
                                                |
                                      firewall_addon.py
                                         |          |
                                    Extract body   Match rules
                                         |          |
                                         v          v
                                     Ollama LLM ← rules.json
                                         |
                                    ALLOW / BLOCK
                                     |         |
                                Forward to   Return 403
                                OpenAI       block page
```

## File Structure

```
ai-firewall/
├── main.py               # Entry point, starts mitmproxy with addon
├── firewall_addon.py      # mitmproxy addon (request + response + websocket hooks)
├── ollama_client.py       # Async Ollama API wrapper
├── rules.py               # Rules loader with hot-reload
├── block_page.py          # Generates HTML/JSON block responses
├── config.py              # Constants and CLI arg parsing
├── rules.json             # User-editable policy rules
├── setup_proxy.py         # Enable/disable Windows system proxy
├── setup_wireguard.py     # Auto-configure WireGuard tunnel
├── install_cert.py        # Install mitmproxy CA cert (Windows)
├── requirements.txt       # mitmproxy, httpx
└── templates/
    └── blocked.html       # Block page template
```
