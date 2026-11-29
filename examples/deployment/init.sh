#!/bin/sh
# Creates the secrets compose.yaml mounts, in ./secrets next to this script:
# the token-signing key, the ID-token key, the database password and the
# TOTP encryption key, each new and random. Existing files are kept, so it is
# safe to run again. Needs OpenSSL.
set -eu
cd "$(dirname "$0")"
umask 077
mkdir -p secrets/keys

test -f secrets/keys/signing-key.pem ||
    openssl genpkey -algorithm Ed25519 -out secrets/keys/signing-key.pem
test -f secrets/keys/id-token-key.pem ||
    openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out secrets/keys/id-token-key.pem
test -f secrets/db-password ||
    openssl rand -hex 24 | tr -d '\n' > secrets/db-password

if ! test -f secrets/secrets.styx; then
    cat > secrets/secrets.styx <<EOF
// Made by init.sh. Keep this file and secrets/keys private.
database {
    password "$(cat secrets/db-password)"
}

mfa {
    totp_keys ({id k1, key "$(openssl rand -base64 32)"})
}
EOF
fi

# The container runs as uid 65532. Docker Desktop maps file access to your
# own user; on Linux, hand the files to that uid instead.
if test "$(uname)" = Linux; then
    echo "On Linux, let the container read the secrets with:"
    echo "  sudo chown -R 65532:65532 $(pwd)/secrets"
fi
echo "Secrets are in $(pwd)/secrets"
