#!/usr/bin/env bash
set -u

LOG_DIR="/home/touseef-yaqoob/COE551-Terrapin-Reproduction/9_Mitigation_Validation/logs"
mkdir -p "$LOG_DIR"

SERVER_PORT=2200
POC_PORT=2201
POC_IMAGE="terrapin-artifacts/ext-downgrade-chacha20-poly1305:latest"
CIPHER_SERVER="chacha20-poly1305@openssh.com"
CIPHER_CLIENT="chacha20-poly1305@openssh.com,aes128-cbc"
MAC_CLIENT="hmac-sha2-256-etm@openssh.com"

cleanup() {
  docker rm -f terrapin-mit-server terrapin-mit-proxy terrapin-mit-client >/dev/null 2>&1 || true
}

run_case() {
  local CASE_ID="$1"
  local CLIENT_IMG="$2"
  local SERVER_IMG="$3"
  local USE_PROXY="$4"

  echo "================================================================"
  echo "[+] Running ${CASE_ID}"
  echo "    Client: ${CLIENT_IMG} | Server: ${SERVER_IMG} | Proxy: ${USE_PROXY}"
  echo "================================================================"

  cleanup

  docker run -d --network host --name terrapin-mit-server \
    "$SERVER_IMG" -d -p "$SERVER_PORT" -o "Ciphers=${CIPHER_SERVER}" >/dev/null

  local TARGET_PORT="$SERVER_PORT"
  if [[ "$USE_PROXY" == "yes" ]]; then
    docker run -d --network host --name terrapin-mit-proxy \
      "$POC_IMAGE" --proxy-port "$POC_PORT" --server-ip "127.0.0.1" --server-port "$SERVER_PORT" >/dev/null
    TARGET_PORT="$POC_PORT"
  fi

  sleep 1

  docker run --network host --name terrapin-mit-client \
    "$CLIENT_IMG" -vvv \
    -o "Ciphers=${CIPHER_CLIENT}" \
    -o "MACs=${MAC_CLIENT}" \
    -o "BatchMode=yes" \
    -p "$TARGET_PORT" victim@127.0.0.1 </dev/null >/dev/null 2>&1 || true

  sleep 1

  docker logs terrapin-mit-client > "${LOG_DIR}/${CASE_ID}_client.log" 2>&1
  docker logs terrapin-mit-server > "${LOG_DIR}/${CASE_ID}_server.log" 2>&1
  if [[ "$USE_PROXY" == "yes" ]]; then
    docker logs terrapin-mit-proxy > "${LOG_DIR}/${CASE_ID}_proxy.log" 2>&1
  fi

  echo "--- Key Client Observations (${CASE_ID}) ---"
  grep -E "kex-strict|strict kex|SSH2_MSG_EXT_INFO|server-sig-algs|Protocol error|unexpected|Connection closed|Permission denied|Corrupted MAC|disconnect" \
    "${LOG_DIR}/${CASE_ID}_client.log" || true
  echo "--- Key Server Observations (${CASE_ID}) ---"
  grep -E "kex-strict|strict kex|SSH2_MSG_EXT_INFO|Protocol error|unexpected|Connection closed|Failed|disconnect|invalid" \
    "${LOG_DIR}/${CASE_ID}_server.log" || true
  echo ""

  cleanup
}

run_case "case1_96p1_direct" "terrapin-artifacts/openssh-client:9.6p1" "terrapin-artifacts/openssh-server:9.6p1" "no"
run_case "case2_96p1_vs_96p1_poc" "terrapin-artifacts/openssh-client:9.6p1" "terrapin-artifacts/openssh-server:9.6p1" "yes"
run_case "case3_95p1_vs_96p1_poc" "terrapin-artifacts/openssh-client:9.5p1" "terrapin-artifacts/openssh-server:9.6p1" "yes"

echo "[+] All 3 mitigation validation cases completed. Logs saved in: ${LOG_DIR}"
