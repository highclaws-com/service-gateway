#!/bin/sh
set -eu

mode=${1:-gateway} # or sandbox

echo "Bootstraping CA ... ($mode mode)"
if [ "$mode" = "gateway" ]; then
    curl -s http://rq_api:8000/api/v1/certs_token/gateway \
        --fail --retry 10 --retry-delay 10 --retry-all-errors \
        --output ~/tok.json
    FINGERPRINT=$(jq -r .root_ca_fingerprint < ~/tok.json)

    step ca bootstrap --ca-url https://step_ca:9000 --force --fingerprint $FINGERPRINT

    echo "Generating gateway certificates (CA Names: $CA_NAMES) ..."
    echo $STEPCA_INIT_PASSWORD > ~/pass.txt
    SUBJECT=$(echo "$CA_NAMES" | cut -d',' -f1)
    SAN_ARGS=""
    OLD_IFS="$IFS"
    IFS=","
    for domain in $CA_NAMES; do
        SAN_ARGS="$SAN_ARGS --san $domain"
    done
    IFS="$OLD_IFS"
    # Idempotent operation, equivalent to a certificate rotation
    step ca certificate $SUBJECT ~/${mode}.crt ~/${mode}.key \
        $SAN_ARGS --force --password-file ~/pass.txt

elif [ "$mode" = "sandbox" ]; then
    if [ ! -s ~/${mode}.crt ]; then
        sni="${BOOTSTRAP_NODE_ID}.${SANDBOX_CA_DOMAIN}"
        url="$SANDBOX_PROVISION_API_CALLBK_PREFIX/api/v1/certs_token/$sni"
        curl -s -b "$JWT_COOKIE_NAME=$SANDBOX_JWT" $url \
            --fail --retry 10 --retry-delay 10 --retry-all-errors \
            --output ~/tok.json
        FINGERPRINT=$(jq -er .root_ca_fingerprint < ~/tok.json)
        CERTS_TOKEN=$(jq -er .token < ~/tok.json)

        ca_url=https://${SANDBOX_CA_CALLBK_SNI}
        step ca bootstrap --ca-url $ca_url --force --fingerprint $FINGERPRINT

        echo "Generating sandbox certificates (SNI: $sni) ..."
        step ca certificate $sni ~/${mode}.crt ~/${mode}.key \
            --force --token $CERTS_TOKEN
    else
        echo "Existing sandbox certificate found; skipping JWT bootstrap."
    fi

elif [ "$mode" = "barebone" ]; then
    cert_dir=/home/apisix/.step/certs
    roots="$cert_dir/roots.pem"
    key="$cert_dir/root_ca.key"

    mkdir -p "$cert_dir"

    # Barebone mode only needs a file at roots.pem because the APISIX config
    # references it. Generate the placeholder once and keep reusing it across
    # container restarts; there is no external CA bootstrap or renewal here.
    if [ ! -s "$roots" ]; then
        step certificate create "Placeholder Root CA" \
          "$roots" \
          "$key" \
          --profile root-ca \
          --no-password --insecure \
          --not-after 87600h \
          --force
    else
        echo 'Existing barebone placeholder CA found; skipping generation.'
    fi

    echo 'Barebone gateway service is on ...'
    exec /docker-entrypoint.sh docker-start

else
    echo "bad mode: $mode"
    exit 1
fi

# Bootstrap establishes the initial trust anchor by:
#   1. downloading ONE root from /root/<fingerprint>,
#   2. verifying its SHA-256 fingerprint, and
#   3. saving it as root_ca.crt.
# Root rotation requires APISIX to trust both the old and new roots.
# Download the complete roots bundle before APISIX starts.
ROOTS="$(step path)/certs/roots.pem"
if step ca roots "$ROOTS.new" --force; then
    mv "$ROOTS.new" "$ROOTS"
    # Change Step CLI defaults from the single bootstrap root:
    #   {"root": ".../certs/root_ca.crt"}
    # to the complete rotation bundle:
    #   {"root": ".../certs/roots.pem"}
    defaults="$(step path)/config/defaults.json"
    jq --arg root "$ROOTS" '.root = $root' "$defaults" > "$defaults.tmp"
    mv "$defaults.tmp" "$defaults"
else
    echo "Warning: failed to download latest roots.pem"
    # Placehold roots.pem as APISIX strictly requires the ROOTS bundle
    if [ ! -f "$ROOTS" ] && [ -f "$(step path)/certs/root_ca.crt" ]; then
        cp "$(step path)/certs/root_ca.crt" "$ROOTS"
    fi
fi

LOG_FILE=~/cert-renew.log

# Refresh a possibly near-expiry leaf and test the complete renewal flow
# before syncing the renewed certificate to APISIX.
echo 'Performing a quick cert sync...'
step ca renew --mtls=false \
    --exec "sh /certs_renew.sh $mode" \
    --force ~/${mode}.crt ~/${mode}.key \
    >> "$LOG_FILE" 2>&1 &

echo 'Setting up a renewal daemon...'
step ca renew --daemon --mtls=false \
    --exec "sh /certs_renew.sh $mode" \
    --force ~/${mode}.crt ~/${mode}.key \
    >> "$LOG_FILE" 2>&1 &

echo 'Starting gateway service in foreground...'
exec /docker-entrypoint.sh docker-start
