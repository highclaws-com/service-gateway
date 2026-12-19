#!/bin/sh

mode=${1:-gateway}
roots="$(step path)/certs/roots.pem"

if step ca roots "$roots.new" --force; then
    if ! cmp -s "$roots" "$roots.new"; then
        mv "$roots.new" "$roots"
        apisix reload
    fi
else
    echo "Warning: failed to fetch updated roots; proceeding to sync leaf certs anyway."
fi

echo "Uploading mTLS certs to APISIX at $(date)..."

if [ "$mode" = "gateway" ]; then
    # gateway-mtls-client:
    # Acts as the client certificate. When the central gateway (Central APISIX)
    # makes requests to individual sandbox gateways (Sandbox APISIX), it presents
    # this certificate to authenticate itself and establish the mTLS connection.
    jq -n --arg cert "$(cat ~/${mode}.crt)" --arg key "$(cat ~/${mode}.key)" \
       '{id: "gateway-mtls-client", type: "client", cert: $cert, key: $key}' \
       > /tmp/d.json

    if curl -sS -o /dev/null \
         -X PUT http://127.0.0.1:9180/apisix/admin/ssls/gateway-mtls-client \
         -H "X-API-KEY: $APISIX_ADMIN_KEY" \
         -H "Content-Type: application/json" \
        --fail --retry 10 --retry-delay 10 --retry-all-errors \
        -d @/tmp/d.json
    then
        echo "Updated gateway-mtls-client."
    else
        echo "Failed to update gateway-mtls-client."
    fi

    # gateway-ssl-ca:
    # Acts as a dedicated server certificate for Bootstrapping, serving as the
    # cornerstone of the mTLS trust chain. A newly created external sandbox
    # must request its mTLS certificate from the central gateway via a
    # specific public domain (e.g. ca.domain.com, matched via SNI against
    # $CA_NAMES). During this initial bootstrap connection, the central
    # gateway must present a server certificate signed by the private Step
    # CA so the sandbox's fingerprint verification succeeds.
    jq -n --arg cert "$(cat ~/${mode}.crt)" \
        --arg key "$(cat ~/${mode}.key)" \
        --arg snis "$CA_NAMES" \
       '{
           id: "gateway-ssl-ca",
           cert: $cert, key: $key,
           snis: ($snis | split(","))
        }' > /tmp/d.json

    if curl -sS -o /dev/null \
         -X PUT http://127.0.0.1:9180/apisix/admin/ssls/gateway-ssl-ca \
         -H "X-API-KEY: $APISIX_ADMIN_KEY" \
         -H "Content-Type: application/json" \
        --fail --retry 10 --retry-delay 10 --retry-all-errors \
        -d @/tmp/d.json
    then
        echo "Updated gateway-ssl-ca."
    else
        echo "Failed to update gateway-ssl-ca."
    fi

elif [ "$mode" = "sandbox" ]; then
    sni="${BOOTSTRAP_NODE_ID}.${SANDBOX_CA_DOMAIN}"

    # sandbox-mtls-server:
    # By configuring the 'client' property, it enforces mTLS verification,
    # requiring the caller (central gateway) to also present a certificate
    # signed by the private Step CA, achieving secure two-way authentication.
    jq -n --arg cert "$(cat ~/${mode}.crt)" --arg key "$(cat ~/${mode}.key)" \
      --arg ca "$(cat ~/.step/certs/roots.pem)" \
      --arg sni "$sni" \
      '{
         id: "sandbox-mtls-server",
         cert: $cert,
         key: $key,
         snis: [$sni],
         client: {
             ca: $ca,
             depth: 2
         }
      }' > /tmp/d.json

    if curl -sS -o /dev/null \
         -X PUT http://127.0.0.1:9180/apisix/admin/ssls/sandbox-mtls-server \
        -H "X-API-KEY: $APISIX_ADMIN_KEY" \
        -H "Content-Type: application/json" \
        --fail --retry 10 --retry-delay 10 --retry-all-errors \
        -d @/tmp/d.json
    then
        echo "Updated sandbox-mtls-server."
    else
        echo "Failed to update sandbox-mtls-server."
    fi

    # sandbox-mtls-caller:
    # Only the central gateway may call this sandbox over HTTPS, because it
    # checks the user's JWT. The mTLS check above is not enough: every sandbox
    # holds a Step-signed cert, so a user could connect to this sandbox's IP
    # directly with their own sandbox's cert and skip the JWT check, e.g.
    #   central gateway cert "CN=ca.domain.com"   -> allowed
    #   user's sandbox cert  "CN=c3d4.domain.com" -> 403
    lua="return function()
        if ngx.var.https == 'on'
            and ngx.var.ssl_client_s_dn ~= 'CN=$SANDBOX_CA_CALLBK_SNI' then
            return 403
        end
    end"
    jq -n --arg lua "$lua" \
        '{plugins: {"serverless-pre-function": {functions: [$lua]}}}' \
        > /tmp/d.json

    if curl -s \
         -X PUT http://127.0.0.1:9180/apisix/admin/global_rules/sandbox-mtls-caller \
        -H "X-API-KEY: $APISIX_ADMIN_KEY" \
        -H "Content-Type: application/json" \
        --fail --retry 10 --retry-delay 10 --retry-all-errors \
        -d @/tmp/d.json
    then
        echo "Updated sandbox-mtls-caller."
    else
        echo "Failed to update sandbox-mtls-caller."
    fi

else
    echo "bad mode: $mode"
    exit 1
fi
