#!/usr/bin/env bash
# Prints an `xcodebuild -destination` that selects an existing iOS Simulator
# iPhone, for the `ios-vaultcore` CI job and for local runs.
#
# Why not a fixed name: the device names on a runner change with the Xcode
# image (iPhone 16, 17, 18 Pro, …), and `-destination 'platform=iOS Simulator'`
# without a name matches no destination (verified with Xcode 27). Why not the
# generic destination: `generic/platform=iOS Simulator` cannot run tests.
#
# Picks the newest installed, available iOS runtime and the first available
# iPhone in it. Never creates, clones, erases or deletes a device; it only
# reads `simctl list`. Prints nothing but `id=<udid>` on stdout so it can be
# substituted directly:
#
#   xcodebuild test -destination "$(scripts/rust-port/ios-simulator-destination.sh)"
#
# IOS_SIM_NAME  prefers a device whose name contains this string (a fixed
#               runner label, e.g. "iPhone 18 Pro"); the newest iPhone is used
#               when it names no available device.
# SIMCTL        simctl command (default `xcrun simctl`).
set -euo pipefail

if [ "$(uname -s)" != "Darwin" ]; then
  echo "ios-simulator-destination: needs macOS (host: $(uname -s))" >&2
  exit 2
fi

# SIMCTL is a command line (e.g. `xcrun simctl`), not a single path.
read -r -a simctl_cmd <<<"${SIMCTL:-xcrun simctl}"
"${simctl_cmd[@]}" list devices available -j | python3 -I -c '
import json
import os
import sys

preferred = os.environ.get("IOS_SIM_NAME", "")
devices = json.load(sys.stdin)["devices"]

def version(runtime):
    return [int(part) for part in runtime.rsplit("iOS-", 1)[-1].split("-") if part.isdigit()]

runtimes = sorted(
    (runtime for runtime in devices if "SimRuntime.iOS-" in runtime),
    key=version,
)
if not runtimes:
    sys.exit("ios-simulator-destination: no available iOS Simulator runtime")

for runtime in reversed(runtimes):
    iphones = [
        device for device in devices[runtime]
        if device.get("isAvailable", True) and device["name"].startswith("iPhone")
    ]
    if not iphones:
        continue
    chosen = next(
        (device for device in iphones if preferred and preferred in device["name"]),
        iphones[0],
    )
    print("id=" + chosen["udid"])
    print(
        "ios-simulator-destination: %s (%s)" % (chosen["name"], runtime.rsplit(".", 1)[-1]),
        file=sys.stderr,
    )
    break
else:
    sys.exit("ios-simulator-destination: no available iOS Simulator iPhone")
'
