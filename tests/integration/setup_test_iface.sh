#!/bin/sh
# Adds a dummy interface with a test address that a sandbox can reach
# through pasta. Unlike the host's main address, which pasta copies
# into the sandbox, this address is not local in the sandbox, so the
# connections leave the sandbox and pass the Drop firewall.
#
# Not persistent: run as root after each reboot. To keep it across
# reboots on a machine with NetworkManager, instead run once:
#   nmcli connection add type dummy ifname drop-test con-name drop-test \
#     ipv4.method manual ipv4.addresses 198.51.100.1/32 ipv6.method disabled
#
# With -c, only checks the setup, exits with 1 if it is missing.
set -eu

IFACE=drop-test
ADDR=198.51.100.1/32

check() {
	ip -4 addr show dev "$IFACE" 2>/dev/null | grep -q "inet $ADDR "
}

if [ "${1:-}" = "-c" ]; then
	check && exit 0
	echo "Test address missing, run: sudo $0" >&2
	exit 1
fi

if [ "$(id -u)" -ne 0 ]; then
	echo "Requires root: sudo $0" >&2
	exit 1
fi

ip link show "$IFACE" >/dev/null 2>&1 || ip link add "$IFACE" type dummy
ip addr replace "$ADDR" dev "$IFACE"
ip link set "$IFACE" up
echo "$IFACE configured with $ADDR"
