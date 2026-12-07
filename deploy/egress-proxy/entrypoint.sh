#!/bin/sh
set -eu

# DNS is relayed from the private worker network through this dual-homed proxy.
dnsmasq --keep-in-foreground --conf-file=/etc/dnsmasq.d/rankbridge.conf &

# Keep Squid in the foreground as the container's main process.
exec squid -N -f /etc/squid/squid.conf
