#!/bin/bash
# Only pfctl queries are privileged. Test fixtures never replace the installed app.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/sdk/go/bin:$PATH"
export SKS_OLD="${1:-$PWD/dist/System-Kill-Switch-1.0.0-macos.zip}"
export SKS_PACKAGE="${2:-$PWD/dist/System-Kill-Switch-1.0.1-macos.dmg}"
export SKS_OLD_VERSION="${3:-1.0.0}"
export SKS_NEW_VERSION="${4:-1.0.1}"
test -f "$SKS_OLD" && test -f "$SKS_PACKAGE" || exit 1
snapshot(){
 sudo /sbin/pfctl -s info 2>/dev/null | grep 'Status: Enabled' >/dev/null
 sudo /sbin/pfctl -a com.apple/systemkillswitch -sr 2>/dev/null |
 awk '/block/{active=1} {print} END {if(!active)exit 1}' | shasum -a 256
}
sudo -v
initial=$(snapshot) || { echo 'PF protection is not active or cannot be read'; exit 1; }
for state in closed open; do
 go test -count=1 -run "^TestMacUpgrade$/^$state$" .
 test "$initial" = "$(snapshot)" || { echo 'PF changed';exit 1; }
done
echo "PASS: $SKS_OLD_VERSION to $SKS_NEW_VERSION, closed and open, PF active and unchanged"
