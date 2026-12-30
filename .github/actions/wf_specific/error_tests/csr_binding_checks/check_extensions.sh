#!/usr/bin/env bash
# Run from the acmeshell bind mount with strict CSR binding enabled.
set -euo pipefail
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

check_finalize() {
    local name=$1 extension=$2 reason=$3 attribute=${4:-}
    local csr
    echo "Checking CSR: $name"
    cat > "$tmp/request.cnf" <<EOF
[req]
prompt = no
distinguished_name = dn
attributes = attrs
req_extensions = extensions
[dn]
CN = $DOMAIN_A
[attrs]
$attribute
[extensions]
subjectAltName = DNS:$DOMAIN_A
$extension
EOF
    openssl req -new -newkey rsa:2048 -nodes -config "$tmp/request.cnf" \
        -keyout "$tmp/key" -outform DER -out "$tmp/request.der"
    csr=$(openssl base64 -A -in "$tmp/request.der" | tr '+/' '-_' | tr -d '=')
    submit_csr "$name" "$csr" "$reason"
}

check_attributes() {
    local attributes=$1 content=$2 reason=$3 csr
    echo "Checking extension requests: $attributes ($content)"
    csr=$(docker exec -i "$ACME_SERVER" python3 - "$DOMAIN_A" "$attributes" "$content" \
        < "$(dirname "${BASH_SOURCE[0]}")/extension_requests.py")
    submit_csr "${attributes//+/-}-$content" "$csr" "$reason"
}

submit_csr() {
    local name=$1 csr=$2 reason=$3 since status=0
    cat > commands.shell <<EOF
newAccount -contacts=csr-bind-$name@bar.local,
newOrder -identifiers=$DOMAIN_A
solve -order=0 -identifier=$DOMAIN_A -challengeType=http-01
poll -order=0
post -body='{"csr":"$csr"}' {{ (order 0).Finalize }}
EOF
    if [[ -z "$reason" ]]; then
        echo 'poll -order=0 -status=valid' >> commands.shell
    fi

    # Scope the server assertions to this attempt, even for repeated badCSR errors.
    since=$(date -u +%Y-%m-%dT%H:%M:%S.%NZ)
    docker exec alma /acmeshell/acmeshell -directory "http://$ACME_SERVER" \
        -postAsGet=true -printResponses -printRequests -autoregister=false \
        --account="" -in /acmeshell/commands.shell > "$tmp/client" 2>&1 || status=$?
    cat "$tmp/client"
    if [[ -z "$reason" ]]; then
        test "$status" -eq 0
        grep -F '"status": "valid"' "$tmp/client"
        grep -F '/acme/cert/' "$tmp/client"
    else
        grep -F 'urn:ietf:params:acme:error:badCSR' "$tmp/client"
        if grep -F '/acme/cert/' "$tmp/client"; then
            echo "Unexpected certificate for $name" >&2
            exit 1
        fi
        docker logs --since "$since" "$ACME_SERVER" > "$tmp/server" 2>&1
        if [[ "$reason" == duplicate ]]; then
            # Some parsers reject multiple lists before binding can name the second OID.
            grep -E 'Error while reading CSR (attributes and )?extensions:|CSR contains attributes or extensions not covered by ACME binding: .*attribute:(1\.2\.840\.113549\.1\.9\.14|1\.3\.6\.1\.4\.1\.311\.2\.1\.14)' "$tmp/server"
        else
            grep -F "$reason" "$tmp/server"
        fi
        grep -F 'ACME problem code=400 type=urn:ietf:params:acme:error:badCSR detail=CSR validation failed' "$tmp/server"
    fi
}

check_finalize ca 'basicConstraints=critical,CA:TRUE' 'basicConstraints:CA'
check_finalize signing 'keyUsage=critical,keyCertSign,cRLSign' 'keyUsage:keyCertSign'
check_finalize ocsp 'extendedKeyUsage=OCSPSigning' 'extendedKeyUsage:OCSPSigning'
# A single PKCS #9 or Microsoft list is allowed only for bound extensions.
for oid in pkcs9 ms; do
    check_attributes "$oid" san ''
    check_attributes "$oid" custom 'extension:1.2.3.4'
    check_attributes "$oid+$oid" san duplicate
done
check_attributes pkcs9+ms san duplicate
check_finalize attribute '' 'attribute:1.2.840.113549.1.9.2' 'unstructuredName=extra'
check_finalize tls 'basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth' ''
