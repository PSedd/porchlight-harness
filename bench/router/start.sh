#!/bin/sh
# Web rig router. The sandbox shares this network namespace and runs as
# AGENT_UID. For that uid only:
#   TCP 443    -> nginx stream on 127.0.0.1:8443: reads the TLS server name and
#                 passes the connection through, unread, only to WEB_HOSTS
#   TCP 80     -> nginx http on 127.0.0.1:8080: proxies only to WEB_HOSTS
#   UDP/TCP 53 -> dnsmasq on 127.0.0.1:5353: answers only names under
#                 WEB_DOMAIN, with their real addresses; refuses the rest
#   anything else is refused.
# The router's own processes (nginx, dnsmasq) are not that uid and reach the
# internet as normal. Nothing is decrypted: the agent sees the site's real
# certificate.
#
# With WEB_PROXY set (host:port of a SOCKS5 proxy, with WEB_PROXY_USER and
# WEB_PROXY_PASS), nginx's onward connections to WEB_HOSTS go through local
# fixed forwards (socks_forward.py) that carry them out through the proxy, so
# the site sees the proxy's exit address, not this machine's. The agent's
# rules are the same either way: it reaches only nginx and dnsmasq.
set -eu
AGENT_UID="${AGENT_UID:-1000}"
DOMAIN="${WEB_DOMAIN:?set WEB_DOMAIN, e.g. site1.example}"
HOSTS="$DOMAIN www.$DOMAIN"
UPSTREAM_DNS="${UPSTREAM_DNS:-1.1.1.1}"

stream_map=""
http_map=""
forwards=""
i=0
for h in $HOSTS; do
  if [ -n "${WEB_PROXY:-}" ]; then
    stream_map="$stream_map        $h 127.0.0.1:$((9443 + i));
"
    http_map="$http_map        $h 127.0.0.1:$((9080 + i));
"
    forwards="$forwards 127.0.0.1:$((9443 + i))=$h:443 127.0.0.1:$((9080 + i))=$h:80"
  else
    stream_map="$stream_map        $h $h:443;
"
  fi
  i=$((i + 1))
done
# Without a proxy, nginx passes plain HTTP straight to the host the request
# names, as before; with one, to that host's local forward.
http_target='$host'
http_upstream_map=""
if [ -n "${WEB_PROXY:-}" ]; then
  http_target='$web_upstream'
  http_upstream_map="    map \$host \$web_upstream {
$http_map        default 127.0.0.1:9;
    }
"
fi

cat > /etc/nginx/nginx.conf <<CONF
include /etc/nginx/modules/*.conf;
user nginx;
worker_processes 1;
error_log /dev/stderr warn;
pid /run/nginx.pid;
events { worker_connections 4096; }
stream {
    resolver $UPSTREAM_DNS ipv6=off;
    map \$ssl_preread_server_name \$upstream {
$stream_map        default 127.0.0.1:9;
    }
    server { listen 127.0.0.1:8443; ssl_preread on; proxy_pass \$upstream; }
}
http {
    resolver $UPSTREAM_DNS ipv6=off;
    access_log off;
$http_upstream_map    server { listen 127.0.0.1:8080 default_server; return 444; }
    server {
        listen 127.0.0.1:8080;
        server_name $HOSTS;
        location / { proxy_pass http://$http_target; proxy_set_header Host \$host; }
    }
}
CONF

if [ -n "${WEB_PROXY:-}" ]; then
  python3 /socks_forward.py --check "$DOMAIN:443"
  # shellcheck disable=SC2086
  python3 /socks_forward.py $forwards &
  sleep 1
fi
nginx
dnsmasq --no-resolv --no-hosts --listen-address=127.0.0.1 --port=5353 --bind-interfaces \
  --filter-AAAA --server="/$DOMAIN/$UPSTREAM_DNS"

# nat: the agent's web and DNS traffic goes to the local filters. The router
# runs on Docker's default bridge, so its resolv.conf names a real resolver
# (compose sets 1.1.1.1) rather than Docker's embedded DNS, and every query the
# agent sends, to any server, lands here.
iptables -t nat -I OUTPUT 1 -m owner --uid-owner "$AGENT_UID" -p tcp --dport 443 -j REDIRECT --to-ports 8443
iptables -t nat -I OUTPUT 2 -m owner --uid-owner "$AGENT_UID" -p tcp --dport 80 -j REDIRECT --to-ports 8080
iptables -t nat -I OUTPUT 3 -m owner --uid-owner "$AGENT_UID" -p udp --dport 53 -j REDIRECT --to-ports 5353
iptables -t nat -I OUTPUT 4 -m owner --uid-owner "$AGENT_UID" -p tcp --dport 53 -j REDIRECT --to-ports 5353
# filter: after the redirects, the agent may reach only loopback. Matched by
# destination, not `-o lo`: the OUTPUT hook keeps the interface the packet was
# first routed to (eth0) even after the nat REDIRECT above rewrites it to
# 127.0.0.1, so `-o lo` never matched and every redirected packet was refused.
if [ -n "${WEB_PROXY:-}" ]; then
  # With a proxy, the local forwards also listen on loopback. They carry any
  # bytes to the site's edge, which would serve another site's name to a
  # client that skipped nginx's name check, so the agent may reach only
  # nginx's and dnsmasq's ports.
  iptables -A OUTPUT -m owner --uid-owner "$AGENT_UID" -d 127.0.0.0/8 -p tcp --dport 8443 -j ACCEPT
  iptables -A OUTPUT -m owner --uid-owner "$AGENT_UID" -d 127.0.0.0/8 -p tcp --dport 8080 -j ACCEPT
  iptables -A OUTPUT -m owner --uid-owner "$AGENT_UID" -d 127.0.0.0/8 -p tcp --dport 5353 -j ACCEPT
  iptables -A OUTPUT -m owner --uid-owner "$AGENT_UID" -d 127.0.0.0/8 -p udp --dport 5353 -j ACCEPT
else
  iptables -A OUTPUT -m owner --uid-owner "$AGENT_UID" -d 127.0.0.0/8 -j ACCEPT
fi
iptables -A OUTPUT -m owner --uid-owner "$AGENT_UID" -p tcp -j REJECT --reject-with tcp-reset
iptables -A OUTPUT -m owner --uid-owner "$AGENT_UID" -j REJECT

touch /run/router-ready
echo "router: ready for $HOSTS"
exec sleep infinity
