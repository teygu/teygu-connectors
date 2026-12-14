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

echo "2. Running autonomous & robotic teleop check within 40 Nm cap (expecting ALLOW)..."
curl -fsS -X POST "$BASE_URL/api/trial/evaluate" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"robotics","variant":"positive","amount":25}'
echo ""

echo "3. Running over-limit 85 Nm + camera-tainted teleop replay check (expecting BLOCK)..."
curl -fsS -X POST "$BASE_URL/api/trial/evaluate" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"robotics","variant":"negative","amount":85}'
echo ""

echo "4. Running valid transaction example (expecting ALLOW)..."
curl -fsS -X POST "$BASE_URL/api/trial/evaluate" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"transaction","variant":"positive","amount":250}'
echo ""

echo "5. Running cap-violation example (expecting BLOCK)..."
curl -fsS -X POST "$BASE_URL/api/trial/evaluate" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"transaction","variant":"negative","amount":1001}'
echo ""

echo "6. Running transitive multi-agent taint example (expecting BLOCK)..."
curl -fsS -X POST "$BASE_URL/api/trial/evaluate" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"agent","variant":"negative"}'
echo ""

echo "7. Running ISO 20022 pacs.008 interbank transfer check (expecting ALLOW)..."
curl -fsS -X POST "$BASE_URL/api/trial/evaluate" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"iso20022","variant":"positive","amount":250}'
echo ""

echo "8. Running ISO 20022 pain.001 CtrlSum smuggling + XXE check (expecting BLOCK)..."
curl -fsS -X POST "$BASE_URL/api/trial/evaluate" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"iso20022","variant":"negative","amount":250}'
echo ""

echo "9. Running custom sector rule with tainted session + human step-up requirement (expecting BLOCK)..."
curl -fsS -X POST "$BASE_URL/api/trial/evaluate" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"custom","variant":"negative","amount":250,"custom_capability":"erp.wire_transfer","custom_limit":1000,"custom_tainted":true,"custom_taint_policy":"step_up"}'
echo ""

echo "10. Revoking temporary key (expecting HTTP 204)..."
CODE_REV="$(curl -sS -o /dev/null -w '%{http_code}' -X DELETE \
  "$BASE_URL/api/trial/keys" \
  -H "Authorization: Bearer $TOKEN")"
echo "   Revoke status: HTTP $CODE_REV"

echo "11. Verifying revoked key rejection (expecting HTTP 401)..."
CODE_AFTER="$(curl -sS -o /dev/null -w '%{http_code}' -X POST \
  "$BASE_URL/api/trial/evaluate" \
  -H "Authorization: Bearer $TOKEN" \
  -H 'Content-Type: application/json' \
  -d '{"scenario":"robotics","variant":"positive","amount":25}')"
echo "   Post-revocation status: HTTP $CODE_AFTER"
