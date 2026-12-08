#!/bin/sh
set -eu

# Build the API integration allowlist from trusted defaults plus operator
# supplied public hostnames. Never accept schemes, paths, ports or wildcards.
allowed_file=${RANKBRIDGE_API_EGRESS_ALLOWED_FILE:-/etc/squid/api-allowed-domains.txt}
default_file=${RANKBRIDGE_API_EGRESS_ALLOWED_DEFAULT_FILE:-/etc/squid/api-allowed-domains.default}
cp "$default_file" "$allowed_file"
old_ifs=$IFS
IFS=','
set -f
for raw_host in ${RANKBRIDGE_API_EGRESS_ALLOWED_HOSTS:-}; do
    host=$(printf '%s' "$raw_host" | tr '[:upper:]' '[:lower:]' | tr -d '[:space:]')
    host=${host#.}
    case "$host" in
        '') continue ;;
        *[!a-z0-9.-]*|*..*|.*|*.)
            echo "Invalid RANKBRIDGE_API_EGRESS_ALLOWED_HOSTS entry: $raw_host" >&2
            exit 1
            ;;
    esac
    case "$host" in
        *[a-z]*) ;;
        *)
            echo "API egress allowlist entries must be DNS hostnames, not IP addresses: $raw_host" >&2
            exit 1
            ;;
    esac
    if [ "${#host}" -gt 253 ]; then
        echo "API egress allowlist hostname exceeds 253 characters: $raw_host" >&2
        exit 1
    fi
    label_ifs=$IFS
    IFS='.'
    set -- $host
    IFS=$label_ifs
    for label do
        if [ -z "$label" ] || [ "${#label}" -gt 63 ]; then
            echo "Invalid DNS label length in API egress allowlist entry: $raw_host" >&2
            exit 1
        fi
        case "$label" in
            -*|*-)
                echo "Invalid DNS label in API egress allowlist entry: $raw_host" >&2
                exit 1
                ;;
        esac
    done
    printf '%s\n' "$host" >> "$allowed_file"
done
set +f
IFS=$old_ifs

# DNS is relayed from the private app network through this dual-homed proxy.
dnsmasq --keep-in-foreground --conf-file=/etc/dnsmasq.d/rankbridge.conf &

# Keep Squid in the foreground as the container's main process.
exec squid -N -f /etc/squid/squid.conf
