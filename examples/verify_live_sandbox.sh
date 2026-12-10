#!/bin/sh
# Smoke-test the public TEYGU synthetic sandbox API (no account required).
set -eu

BASE_URL="${TEYGU_SANDBOX_URL:-https://api.teygu.com}"

echo "1. Minting temporary trial key (HTTP 201)..."
KEY_JSON="$(curl -fsS -X POST "$BASE_URL/api/trial/keys" \
  -H 'Content-Type: application/json' \
  -d '{}')"
TOKEN="$(printf '%s' "$KEY_JSON" | sed -n 's/.*"key":"\([^"]*\)".*/\1/p')"
if [ -z "$TOKEN" ]; then
  echo "Failed to parse temporary trial key from response." >&2
  exit 1
fi
echo "   Temporary key issued (30 min TTL, synthetic data only)."

echo "2. Running valid transaction example (expecting ALLOW)..."
curl -fsS -X POST "$BASE_URL/api/trial/evaluate" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"transaction","variant":"positive","amount":250}'
echo ""

echo "3. Running cap-violation example (expecting BLOCK)..."
curl -fsS -X POST "$BASE_URL/api/trial/evaluate" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"transaction","variant":"negative","amount":1001}'
echo ""

echo "4. Revoking temporary key (expecting HTTP 204)..."
CODE_REV="$(curl -sS -o /dev/null -w '%{http_code}' -X DELETE \
  "$BASE_URL/api/trial/keys" \
  -H "Authorization: Bearer $TOKEN")"
echo "   Revoke status: HTTP $CODE_REV"

echo "5. Verifying revoked key rejection (expecting HTTP 401)..."
CODE_AFTER="$(curl -sS -o /dev/null -w '%{http_code}' -X POST \
  "$BASE_URL/api/trial/evaluate" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"transaction","variant":"positive","amount":250}')"
echo "   Post-revocation status: HTTP $CODE_AFTER"
