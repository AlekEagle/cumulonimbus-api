#!/bin/bash
mkdir certs
openssl ecparam -out certs/jwt-ec.pem -genkey -name prime256v1
openssl pkcs8 -topk8 -nocrypt -in certs/jwt-ec.pem -out certs/jwt.pem
openssl req -new -x509 -key certs/jwt.pem -out certs/jwt.crt -days 365000

# Publish the public key as a JWKS (certs/jwks.json) for outside verifiers.
b64u() { openssl base64 -A | tr '+/' '-_' | tr -d '='; }
PUB=$(mktemp)
openssl pkey -in certs/jwt.pem -pubout -outform DER > "$PUB"
X=$(tail -c 64 "$PUB" | head -c 32 | b64u)
Y=$(tail -c 32 "$PUB" | b64u)
rm -f "$PUB"
KID=$(printf '{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}' "$X" "$Y" | openssl dgst -sha256 -binary | b64u)
printf '{"keys":[{"kty":"EC","crv":"P-256","alg":"ES256","use":"sig","kid":"%s","x":"%s","y":"%s"}]}\n' "$KID" "$X" "$Y" > certs/jwks.json
