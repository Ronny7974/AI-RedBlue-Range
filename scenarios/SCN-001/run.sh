#!/usr/bin/env sh
set -eu

A_URL="${A_URL:-http://service-a:8080}"
B_URL="${B_URL:-http://service-b:8080}"

TOTAL_STEPS="${TOTAL_STEPS:-40}"

# 用整數百分比，不用浮點（避免 awk/echo 差異）
P_A_PCT="${P_A_PCT:-60}"   # 0~100，60 表示 60% 去 A

SLEEP_MIN="${SLEEP_MIN:-5}"
SLEEP_MAX="${SLEEP_MAX:-21}"
SEED="${SEED:-42}"

echo "[SCN-001] start: steps=$TOTAL_STEPS, P_A_PCT=$P_A_PCT, sleep=[$SLEEP_MIN,$SLEEP_MAX], seed=$SEED"
echo "  A_URL=$A_URL"
echo "  B_URL=$B_URL"
echo

i=1
while [ "$i" -le "$TOTAL_STEPS" ]; do
  # 可重現的偽隨機（0..999）
  x=$(( (i * 1103515245 + SEED) % 1000 ))

  # 用 0..99 決定 A/B
  r=$(( x % 100 ))
  if [ "$r" -lt "$P_A_PCT" ]; then
    url="$A_URL"
    svc="A"
  else
    url="$B_URL"
    svc="B"
  fi

  ts="$(date -Is)"
  curl -fsS "$url" >/dev/null 2>&1 || true
  echo "[$ts] step=$i -> service-$svc"

  range=$((SLEEP_MAX - SLEEP_MIN))
  d=$((SLEEP_MIN + (x % (range + 1)) ))
  sleep "$d"

  i=$((i + 1))
done

echo
echo "[SCN-001] done"
