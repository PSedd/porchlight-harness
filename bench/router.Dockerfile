# The web rig's router: the agent's only way out to the internet. The sandbox
# joins this container's network namespace (network_mode: service:router) and
# runs as uid 1000; router/start.sh redirects or refuses every packet that uid
# sends. A change here changes what the agent can reach, so it is a change to
# the experiment; see docs/vm-setup.md for the isolation check.
FROM alpine:3.22
RUN apk add --no-cache nginx nginx-mod-stream dnsmasq iptables python3
COPY router/start.sh /start.sh
# the way out through a SOCKS5 proxy, used only when WEB_PROXY is set
COPY router/socks_forward.py /socks_forward.py
ENTRYPOINT ["/bin/sh", "/start.sh"]
