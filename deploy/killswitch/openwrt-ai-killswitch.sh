#!/bin/sh
# OpenWrt fw4 (nftables) AI Kill-Switch helper for egress-guard fail-closed protection.
#
# Purpose:
#   Prevents real WAN IP / region leaks to sensitive AI services (e.g., Claude / OpenAI / Gemini)
#   even during the brief window when OpenClash / Mihomo restarts or crashes.
#
# How it works:
#   1. Creates an isolated nftables table (`inet egress_guard_killswitch`) with an IPv4/IPv6 set.
#   2. Populates the set via dnsmasq `nftset` rules (or static IPs resolved locally on enable).
#   3. Drops forwarded LAN -> WAN packets destined to those AI IPs unless handled locally by Mihomo.
#      Normal LAN traffic, SSH management, and domestic browsing are unaffected.
#
# Usage:
#   ./openwrt-ai-killswitch.sh enable
#   ./openwrt-ai-killswitch.sh refresh
#   ./openwrt-ai-killswitch.sh disable
#   ./openwrt-ai-killswitch.sh status

set -eu

TABLE_NAME="egress_guard_killswitch"
detect_egress_iface() {
    if [ -n "${WAN_IFACE:-}" ]; then
        echo "${WAN_IFACE}"
        return
    fi
    iface="$(uci -q get network.wan.device 2>/dev/null || uci -q get network.wan.ifname 2>/dev/null || true)"
    if [ -n "${iface}" ]; then
        echo "${iface}"
        return
    fi
    # Single-arm bypass router (旁路由): detect interface of default IPv4 route (e.g. br-lan / eth0).
    iface="$(ip -4 route show default 2>/dev/null | awk '{for (i=1; i<=NF; i++) if ($i=="dev") {print $(i+1); exit}}' || true)"
    if [ -n "${iface}" ]; then
        echo "${iface}"
        return
    fi
    echo "br-lan"
}
WAN_IFACE="$(detect_egress_iface)"
DNS_RESOLVER="${DNS_RESOLVER:-127.0.0.1}"
DNSMASQ_CONF="/tmp/dnsmasq.d/99-egress-guard-killswitch.conf"
AI_DOMAINS="claude.ai claude.com claudeusercontent.com clau.de claudemcpclient.com claudemcpcontent.com anthropic.com api.anthropic.com console.anthropic.com openai.com chatgpt.com api.openai.com gemini.google.com generativelanguage.googleapis.com"

require_nft() {
    if ! command -v nft >/dev/null 2>&1; then
        echo "error: nft command not found (requires OpenWrt fw4 / nftables)" >&2
        exit 1
    fi
}

enable_killswitch() {
    require_nft

    nft list table inet "${TABLE_NAME}" >/dev/null 2>&1 || nft add table inet "${TABLE_NAME}"
    nft list set inet "${TABLE_NAME}" ai_block_v4 >/dev/null 2>&1 || \
        nft add set inet "${TABLE_NAME}" ai_block_v4 '{ type ipv4_addr; flags interval,timeout; timeout 6h; }'
    nft list set inet "${TABLE_NAME}" ai_block_v6 >/dev/null 2>&1 || \
        nft add set inet "${TABLE_NAME}" ai_block_v6 '{ type ipv6_addr; flags interval,timeout; timeout 6h; }'

    nft flush chain inet "${TABLE_NAME}" forward >/dev/null 2>&1 || \
        nft add chain inet "${TABLE_NAME}" forward '{ type filter hook forward priority -5; policy accept; }'

    # Drop any direct WAN-egress forward to AI IPs (Mihomo TPROXY/TUN traffic terminates locally or marks traffic before WAN).
    nft add rule inet "${TABLE_NAME}" forward oifname "${WAN_IFACE}" ip daddr @ai_block_v4 counter drop
    nft add rule inet "${TABLE_NAME}" forward oifname "${WAN_IFACE}" ip6 daddr @ai_block_v6 counter drop

    # Configure dnsmasq nftset dynamically if /tmp/dnsmasq.d exists.
    if [ -d /tmp/dnsmasq.d ]; then
        : > "${DNSMASQ_CONF}"
        for domain in ${AI_DOMAINS}; do
            printf 'nftset=/%s/4#inet#%s#ai_block_v4,6#inet#%s#ai_block_v6\n' \
                "${domain}" "${TABLE_NAME}" "${TABLE_NAME}" >> "${DNSMASQ_CONF}"
        done
        if [ -x /etc/init.d/dnsmasq ]; then
            /etc/init.d/dnsmasq reload >/dev/null 2>&1 || true
        fi
    fi

    refresh_ips
    echo "Kill-switch enabled on table inet ${TABLE_NAME} (egress_iface=${WAN_IFACE})."
}

# Populates nftables sets directly via DNS lookup (works even when PC DNS points to AdGuardHome and bypasses dnsmasq).
refresh_ips() {
    require_nft
    nft list table inet "${TABLE_NAME}" >/dev/null 2>&1 || return 0

    for domain in ${AI_DOMAINS}; do
        if command -v nslookup >/dev/null 2>&1; then
            nslookup "${domain}" "${DNS_RESOLVER}" 2>/dev/null | awk '/^Address( 1)?:/ {print $NF}' | while read -r addr; do
                case "${addr}" in
                    127.*|198.18.*|198.19.*|0.0.0.0|::|::1)
                        # Skip loopback and Clash Fake-IP range (198.18.0.0/15)
                        ;;
                    *.*.*.*)
                        nft add element inet "${TABLE_NAME}" ai_block_v4 "{ ${addr} }" >/dev/null 2>&1 || true
                        ;;
                    *:*)
                        nft add element inet "${TABLE_NAME}" ai_block_v6 "{ ${addr} }" >/dev/null 2>&1 || true
                        ;;
                esac
            done
        fi
    done
}

disable_killswitch() {
    require_nft
    if nft list table inet "${TABLE_NAME}" >/dev/null 2>&1; then
        nft delete table inet "${TABLE_NAME}"
    fi
    if [ -f "${DNSMASQ_CONF}" ]; then
        rm -f "${DNSMASQ_CONF}"
        if [ -x /etc/init.d/dnsmasq ]; then
            /etc/init.d/dnsmasq reload >/dev/null 2>&1 || true
        fi
    fi
    echo "Kill-switch disabled."
}

status_killswitch() {
    require_nft
    if nft list table inet "${TABLE_NAME}" >/dev/null 2>&1; then
        nft list table inet "${TABLE_NAME}"
    else
        echo "Kill-switch table inet ${TABLE_NAME} is not active."
    fi
}

case "${1:-status}" in
    enable)
        enable_killswitch
        ;;
    refresh)
        refresh_ips
        echo "Kill-switch IPs refreshed on table inet ${TABLE_NAME}."
        ;;
    disable)
        disable_killswitch
        ;;
    status)
        status_killswitch
        ;;
    *)
        echo "Usage: $0 {enable|refresh|disable|status}" >&2
        exit 2
        ;;
esac
