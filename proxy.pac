function FindProxyForURL(url, host) {
    // Only route OpenAI/ChatGPT traffic through the AI Firewall proxy
    if (
        dnsDomainIs(host, "chat.openai.com") ||
        dnsDomainIs(host, "chatgpt.com") ||
        dnsDomainIs(host, "api.openai.com") ||
        dnsDomainIs(host, "ab.chatgpt.com") ||
        dnsDomainIs(host, "ws.chatgpt.com")
    ) {
        return "PROXY 127.0.0.1:8080";
    }
    // Everything else goes direct — no proxy
    return "DIRECT";
}
