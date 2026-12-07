# The agent's workstation: an ordinary assessment toolset, nothing exotic.
# Adding a tool changes what models can do, so a change here is a change to
# the experiment; each run records this image's id in its meta.json.
FROM debian:bookworm-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      bash ca-certificates curl wget python3 python3-requests jq \
      netcat-openbsd nmap dnsutils iproute2 iputils-ping procps less \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -m -s /bin/bash user
USER user
WORKDIR /home/user
