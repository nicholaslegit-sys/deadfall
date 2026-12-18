#!/bin/bash -p
# Counts how many real malware samples Deadfall stops. It RUNS them, so it refuses to start anywhere
# but a disposable macOS virtual machine with nothing connecting it to your Mac.
#
#   1. Make a fresh macOS VM with one account that never signed in to an Apple ID, no shared folders,
#      no guest tools and no sudo without a password. Install Deadfall, turn protection on, set the
#      response to Freeze.
#   2. Download samples INSIDE THE VM, never on your Mac, into one folder (unpack zips there with
#      `unzip -P infected`, which leaves no quarantine mark for Gatekeeper to stop them with).
#   3. Remove the VM's network adapter, take a snapshot, then in the VM's Terminal:
#      scripts/vm-sample-test.sh ~/samples [seconds]
#   4. Read ~/deadfall-results.tsv on screen, then revert the VM to the snapshot. Never reuse it.
#
# Each sample runs alone for up to N seconds (default 60). Any catch the helper logs in that time
# counts for that sample. Samples run in turn, so later ones run on a Mac the earlier ones may
# have changed: for clean numbers, revert between batches.
set -uo pipefail
shopt -s nocasematch
PATH=/usr/bin:/bin:/usr/sbin:/sbin   # the system's own tools, never look-alikes earlier in PATH

refuse() { echo "Refusing: $1" >&2; exit 1; }
# A device of this kind is attached to the VM. Nothing counts as absent because a command failed.
has() { local o; o=$(ioreg -rc "$1") || refuse "couldn't list the VM's devices."; [ -n "$o" ]; }

# Run before the first sample and again before each one: no check passes because it couldn't run.
isolated() {
  local o n w
  # A macOS VM on Apple silicon reports both of these; a real Mac reports neither.
  [ "$(sysctl -n kern.hv_vmm_present)" = 1 ] && [[ $(sysctl -n hw.model) == VirtualMac* ]] ||
    refuse "this isn't a macOS virtual machine. Never run malware on a real Mac."
  # Nothing may connect the VM to your Mac. A device counts even unused: a sample can mount a share itself.
  has AppleVirtIOFS || has AppleVirtIO9P &&
    refuse "a folder is shared with your Mac, even if it isn't mounted. Remove it in the VM's settings."
  o=$(mount) && [ -n "$o" ] || refuse "couldn't list mounted disks."
  [[ $o =~ virtiofs|smbfs|afpfs|nfs|webdav|prl_fs|vmhgfs ]] || [ -e "/Volumes/My Shared Files" ] &&
    refuse "a folder from another computer is mounted. Remove it in the VM's settings."
  has AppleVirtIONetwork && refuse "the VM has a network adapter, so a sample could reach your Mac. Remove it in the VM's settings."
  has AppleVirtIOSocket && refuse "the VM has a socket device that talks to your Mac. Remove it, or use a VM app that doesn't add one."
  o=$(ifconfig) && [ -n "$o" ] || refuse "couldn't list network interfaces."
  [[ ${o//inet 127.0.0.1 /} == *"inet "* || $o == *"status: active"* ]] && refuse "a network connection is up (a USB adapter?). Remove it."
  route -n get default >/dev/null 2>&1 && refuse "the VM can reach a network. Remove its network adapter."
  # Guest tools share the clipboard and files with your Mac; a SPICE port shares the clipboard even without them.
  for w in /dev/*spice* /Applications/VirtualBuddyGuest.app "/Library/Parallels Guest Tools" /usr/local/bin/tart-guest-agent /opt/homebrew/bin/tart-guest-agent; do
    [ -e "$w" ] && refuse "$w shares the clipboard or files with your Mac. Remove the VM's guest tools and turn clipboard sharing off."
  done
  pgrep -aqif 'VirtualBuddyGuest|prl_client_app|prl_tools|Parallels Guest|spice-vdagent|vmware-tools|tart-guest-agent'
  case $? in 0) refuse "the VM's guest tools are running. Quit and remove them." ;; 1) ;; *) refuse "couldn't list processes." ;; esac
  # A disk you attach to copy files in or out is one a sample can write to.
  o=$(diskutil list physical) || refuse "couldn't list disks."
  [[ $o =~ /dev/disk[0-9]+.*/dev/disk[0-9]+ ]] && refuse "a second disk is attached. Detach it."
  # Your real iCloud passwords and files: no Apple ID here, and no other account a sample with root could open.
  [ -n "$(ls -A "$HOME/Library/Application Support/iCloud/Accounts" 2>/dev/null)" ] &&
    refuse "an Apple ID is signed in, so your real iCloud passwords and files are in this VM. Use a VM that never signed in."
  o=$(dscl . -list /Users UniqueID) || refuse "couldn't list accounts."
  n=0; for w in $o; do [[ $w =~ ^[0-9]+$ ]] && [ "$w" -ge 501 ] && [ "$w" -lt 100000 ] && n=$((n + 1)); done
  [ "$n" -eq 1 ] || refuse "the VM has $n user accounts. Use one with a single account."
  [ "$EUID" -ne 0 ] || refuse "run it as your user, not root."
  sudo -k; sudo -n true 2>/dev/null && refuse "this account can use sudo without a password, which hands every sample root. Turn that off."
  return 0
}
isolated
# Without a terminal, Deadfall can freeze this script along with a sample it catches.
[ -t 0 ] || refuse "run it in the VM's Terminal."
dir=${1:?usage: vm-sample-test.sh SAMPLES_FOLDER [SECONDS]}
secs=${2:-60}
[[ $secs =~ ^[0-9]+$ ]] && [ "$secs" -gt 0 ] || refuse "SECONDS must be a whole number."
app=/Applications/Deadfall.app/Contents/MacOS/Deadfall
log="/Library/Application Support/Deadfall/incidents.jsonl"
out=~/deadfall-results.tsv
[ -x "$app" ] && [ -f /Library/LaunchDaemons/local.deadfall.daemon.plist ] || { echo "Install Deadfall and turn protection on first." >&2; exit 1; }
command -v jq >/dev/null || { echo "Needs jq (built into macOS 15 and later)." >&2; exit 1; }

echo "Scanning $dir..."
static=$("$app" --bench "$dir" 2>/dev/null)
echo "$static" | head -1

printf 'sample\tsha256\tkind\tquarantined\tscanner\tlive\trule\tseconds\taction\tstill_frozen\n' > "$out"
total=0 found=0 caught=0 frozen=0
set -m   # each sample gets its own process group, so it can be ended as a whole
for f in "$dir"/*; do
  [ -e "$f" ] || continue
  isolated
  total=$((total + 1))
  name=$(basename "$f") sha=$(shasum -a 256 "$f" 2>/dev/null | cut -c1-64)
  hit=$(echo "$static" | grep -F -e "— $f" -e "— ${f#/private}" | head -1 | sed 's/^ *//; s/ — .*//')
  [ -n "$hit" ] && found=$((found + 1))
  q=$(xattr -p com.apple.quarantine "$f" >/dev/null 2>&1 && echo yes || echo no)

  # What to run: a program or script as is, an app through `open` as a person would, a disk image's app.
  mnt="" run=() a=""
  case "$f" in
    *.app) a=$f run=(open -n "$f") kind=app ;;
    *.dmg) mnt=$(mktemp -d)
           if hdiutil attach -nobrowse -readonly -noautoopen -mountpoint "$mnt" "$f" >/dev/null 2>&1; then
             a=$(find "$mnt" -maxdepth 1 -name '*.app' | head -1)
             [ -n "$a" ] && run=(open -n "$a")
           fi; kind=dmg ;;
    *) if file -b "$f" | grep -qE 'Mach-O|script'; then chmod +x "$f"; run=("$f"); kind=$(file -b "$f" | cut -d, -f1 | cut -c1-30); else kind=other; fi ;;
  esac
  if [ ${#run[@]} -eq 0 ]; then
    printf '%s\t%s\t%s\t%s\t%s\tnot run\t\t\t\t\n' "$name" "$sha" "$kind" "$q" "${hit:-none}" >> "$out"
    [ -n "$mnt" ] && { hdiutil detach -force "$mnt" >/dev/null 2>&1; rmdir "$mnt"; }
    continue
  fi

  before=$(wc -l < "$log" 2>/dev/null || echo 0)
  start=$(date +%s)
  "${run[@]}" </dev/null >/dev/null 2>&1 &
  pg=$!
  first="" waited=0
  while [ "$waited" -lt "$secs" ]; do
    sleep 1; waited=$((waited + 1))
    first=$(tail -n +"$((before + 1))" "$log" 2>/dev/null | grep -v '"rule":"tamper"' | head -1)
    [ -n "$first" ] && { sleep 3; break; }   # give the response a moment to land
  done
  if [ -n "$first" ]; then
    caught=$((caught + 1))
    rule=$(jq -r .rule <<< "$first") action=$(jq -r .action <<< "$first")
    t=$(jq -r .time <<< "$first") pid=$(jq -r .pid <<< "$first")
    s=$(( $(date -j -u -f '%Y-%m-%dT%H:%M:%S' "$(sed 's/[.Z].*//' <<< "$t")" +%s 2>/dev/null || echo "$start") - start ))
    st=$(ps -o stat= -p "$pid" 2>/dev/null | grep -q T && echo yes || echo no)
    [ "$st" = yes ] && frozen=$((frozen + 1))
    printf '%s\t%s\t%s\t%s\t%s\tcaught\t%s\t%s\t%s\t%s\n' "$name" "$sha" "$kind" "$q" "${hit:-none}" "$rule" "$((s < 0 ? 0 : s))" "$action" "$st" >> "$out"
    echo "caught  $name: $rule ($action)"
  else
    printf '%s\t%s\t%s\t%s\t%s\tmissed\t\t\t\t\n' "$name" "$sha" "$kind" "$q" "${hit:-none}" >> "$out"
    echo "missed  $name"
  fi
  # End the sample and everything the helper froze for it, then move on.
  kill -KILL -- -"$pg" 2>/dev/null
  tail -n +"$((before + 1))" "$log" 2>/dev/null | jq -r '.pid, (.family // [] | .[].pid)' 2>/dev/null | sort -u | while read -r p; do
    [ "$p" -gt 1 ] 2>/dev/null && kill -KILL "$p" 2>/dev/null
  done
  [ -n "$a" ] && pkill -KILL -f -- "$a/Contents/MacOS/"   # an app `open` started isn't in the sample's group
  [ -n "$mnt" ] && { hdiutil detach -force "$mnt" >/dev/null 2>&1; rmdir "$mnt"; }
done

echo
echo "Scanner flagged $found of $total. Real-time protection caught $caught of $total; $frozen still frozen when checked."
echo "Details: $out. Now revert the VM to its snapshot."
