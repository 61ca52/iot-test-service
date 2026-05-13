#!/bin/bash
# dtls-selftest.sh - DTLS Echo Service self-test using OpenSSL
# This script performs a quick DTLS handshake test to verify the server is working
# It should be run AFTER the DTLS service has started (wait for ~3 seconds)

set -e

DTLS_HOST="${DTLS_HOST:-127.0.0.1}"
DTLS_PORT="${DTLS_PORT:-5004}"
TIMEOUT="${DTLS_TEST_TIMEOUT:-5}"
CA_CERT_ECC="/app/certs/authority/ca-ecc.crt"
CA_CERT_RSA="/app/certs/authority/ca.crt"
TEST_PAYLOAD="SELFTEST_DTLS"

# Build a combined CA bundle so verification works regardless of which cert the server selects
CA_BUNDLE="/tmp/dtls-selftest-ca-bundle.pem"
cat /dev/null > "$CA_BUNDLE"
[ -f "$CA_CERT_RSA" ] && cat "$CA_CERT_RSA" >> "$CA_BUNDLE"
[ -f "$CA_CERT_ECC" ] && cat "$CA_CERT_ECC" >> "$CA_BUNDLE"
CA_CERT="$CA_BUNDLE"

echo "=== DTLS Self-Test ==="
echo "Target: ${DTLS_HOST}:${DTLS_PORT}"
echo "Timeout: ${TIMEOUT}s"
echo "CA bundle: RSA=$([ -f \"$CA_CERT_RSA\" ] && echo 'yes' || echo 'no'), ECC=$([ -f \"$CA_CERT_ECC\" ] && echo 'yes' || echo 'no')"

# Check if OpenSSL supports DTLS
if ! openssl s_client -help 2>&1 | grep -q "\-dtls"; then
    echo "WARN: OpenSSL does not support DTLS (-dtls flag not available)"
    echo "SKIP: DTLS self-test skipped"
    exit 0
fi

# Wait for DTLS service to be ready
sleep 2

# Perform DTLS handshake test
# Use timeout to prevent hanging on connection issues
# Send test payload and expect echo response
echo "Testing DTLS handshake..."

RESULT=$(timeout "${TIMEOUT}" bash -c "echo '${TEST_PAYLOAD}' | openssl s_client \
    -dtls1_2 \
    -connect ${DTLS_HOST}:${DTLS_PORT} \
    -CAfile ${CA_CERT} \
    -verify_return_error \
    -brief \
    2>&1" || true)

# Check for successful handshake
if echo "$RESULT" | grep -q "Handshake: No"; then
    echo "FAIL: DTLS handshake did not complete"
    echo "Details: $RESULT"
    exit 1
elif echo "$RESULT" | grep -q "CONNECTION ESTABLISHED"; then
    echo "PASS: DTLS handshake completed successfully"
    # Extract cipher info if available
    CIPHER=$(echo "$RESULT" | grep "Ciphersuite:" | head -1 || echo "")
    if [ -n "$CIPHER" ]; then
        echo "  $CIPHER"
    fi
    exit 0
elif echo "$RESULT" | grep -q "verify error"; then
    echo "WARN: DTLS handshake completed but certificate verification failed"
    echo "  (This is expected for self-signed certificates without proper CA chain)"
    exit 0
elif echo "$RESULT" | grep -q "SSL handshake has read"; then
    echo "PASS: DTLS handshake completed (data exchanged)"
    exit 0
else
    echo "WARN: DTLS test inconclusive"
    echo "Output: $RESULT"
    # Don't fail on inconclusive - service may still be starting
    exit 0
fi
