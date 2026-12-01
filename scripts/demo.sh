#!/bin/sh
# Sends 3 allowed and 3 blocked HTTPS requests through a running proxy.
# The allowed requests need internet access.
PROXY="${PROXY:-http://localhost:8080}"
failed=0

if ! curl -fsS --noproxy '*' --max-time 5 "$PROXY/healthz" >/dev/null; then
  echo "proxy is not reachable at $PROXY (start it with: go run .)" >&2
  exit 1
fi

# http_connect is the status the proxy returned to the CONNECT request.
check() {
  want="$1"
  url="$2"
  got=$(curl -s -o /dev/null --max-time 15 --noproxy '' -x "$PROXY" -w '%{http_connect}' "$url")
  if [ "$got" = "$want" ]; then result=PASS; else result=FAIL; failed=1; fi
  echo "$result  proxy returned $got (want $want)  $url"
}

echo "Allowed:"
check 200 https://github.com
check 200 https://api.github.com
check 200 https://raw.githubusercontent.com

echo "Blocked:"
check 403 https://example.com
check 403 https://pastebin.com
check 403 https://attacker.example.net

exit "$failed"
