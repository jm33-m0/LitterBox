#!/usr/bin/env bash
# Generates the CA and per-node TLS material for the Elastic stack.
# Runs inside the Elasticsearch image (certutil + unzip are there), as root,
# with $STACK_DIR/certs mounted at /certs.
set -euo pipefail

ESBIN=/usr/share/elasticsearch/bin
cd /certs

if [ -f ca/ca.crt ] && [ -f elasticsearch/elasticsearch.chain.pem ] \
  && [ -f kibana/kibana.crt ] && [ -f fleet-server/fleet-server.crt ]; then
  echo "certs already present"
  exit 0
fi

rm -rf ca.zip certs.zip instances.yml ca elasticsearch kibana fleet-server

"$ESBIN/elasticsearch-certutil" ca --silent --pem -out /certs/ca.zip
unzip -q -o /certs/ca.zip -d /certs
rm -f /certs/ca.zip

san_ips="127.0.0.1, 169.254.1.2"
if [ -n "${EXTRA_SAN_IPS:-}" ]; then
  san_ips="$san_ips, $EXTRA_SAN_IPS"
fi

cat > /certs/instances.yml <<EOF
instances:
  # The Windows EDR guest reaches every published port through pasta, which
  # maps host.containers.internal to the host (169.254.1.2). The certs have to
  # name those addresses or the agent rejects them at enrollment time.
  - name: elasticsearch
    dns: [elasticsearch, localhost, host.containers.internal, host.docker.internal]
    ip: [$san_ips]
  - name: kibana
    dns: [kibana, localhost, host.containers.internal, host.docker.internal]
    ip: [$san_ips]
  - name: fleet-server
    dns: [fleet-server, localhost, host.containers.internal, host.docker.internal]
    ip: [$san_ips]
EOF

"$ESBIN/elasticsearch-certutil" cert --silent --pem \
  -in /certs/instances.yml \
  --ca-cert /certs/ca/ca.crt --ca-key /certs/ca/ca.key \
  -out /certs/certs.zip
unzip -q -o /certs/certs.zip -d /certs
rm -f /certs/certs.zip /certs/instances.yml

cat /certs/elasticsearch/elasticsearch.crt /certs/ca/ca.crt \
  > /certs/elasticsearch/elasticsearch.chain.pem

# Elasticsearch, Kibana and Fleet all run as non-root; the container's root
# group can read.
chmod -R a+rX /certs
echo "certs generated"
