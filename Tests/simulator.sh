#!/usr/bin/env bash
# Runs the example app's tests in an iPhone simulator, which shares the
# loopback interface of this Mac with the issuer.
set -euo pipefail
issuer=$1 result=$2
"$issuer" &
trap 'kill $!' EXIT
curl -sf --retry 20 --retry-connrefused --retry-delay 1 -o /dev/null \
  http://127.0.0.1:8081/east/.well-known/openid-configuration
device=$(xcrun simctl list devices available -j | python3 -c '
import json, sys
devices = json.load(sys.stdin)["devices"]
runtime = max((r for r in devices if ".iOS-" in r and any("iPhone" in d["name"] for d in devices[r])),
              key=lambda r: [int(n) for n in r.split(".iOS-")[1].split("-")])
print(next(d["udid"] for d in devices[runtime] if "iPhone" in d["name"]))')
xcodebuild test -quiet -project "$(dirname "$0")/../Example/AuthikaExample.xcodeproj" -scheme AuthikaExample \
  -destination "platform=iOS Simulator,id=$device" -resultBundlePath "$result" -parallel-testing-enabled NO || {
  status=$?
  # The quiet log names failed tests without their reasons.
  xcrun xcresulttool get test-results summary --path "$result" --compact |
    python3 -c '
import json, sys
for failure in json.load(sys.stdin).get("testFailures", []):
    print(failure.get("testName"), "-", failure.get("failureText"))' || true
  exit $status
}
