#!/bin/bash
# Lists what Deadfall's helper caught on this CI machine, and fails if it took Deadfall's own setup for an attack on itself.
# Nothing else here touches Deadfall or pipes a download into a shell, so any tamper or loader catch is one, and so is any
# catch of a Deadfall program. Except missed events: a CI machine's floods are its own.
set -euo pipefail
LOG="/Library/Application Support/Deadfall/incidents.jsonl"
caught=$(sudo cat "$LOG")
echo "What the helper caught while it ran:"
jq -r '"\(.time) \(.rule) \(.action): \(.title). \(.detail)"' <<< "$caught" | cut -c1-300
own=$(jq -r 'select(.title != "Deadfall missed events" and (.rule == "tamper" or .rule == "loader" or (.exe // "" | test("deadfall"; "i")))) | "\(.action): \(.title)"' <<< "$caught")
[ -z "$own" ] || { echo "::error::Deadfall took its own setup for an attack: ${own//$'\n'/; }"; exit 1; }
