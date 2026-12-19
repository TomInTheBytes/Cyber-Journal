#!/usr/bin/env bash
# =============================================================================
# kali-setup.sh - post-install setup for a fresh Kali VM
# =============================================================================
# Usage:
#   chmod +x kali-setup.sh && ./kali-setup.sh      # full setup (run as normal user, NOT root)
#   ./kali-setup.sh burp-cert                      # only (re)import Burp CA cert
#                                                  # (Burp must be running, proxy on 127.0.0.1:8080)
#
# What it does, in order:
#   1.  Enable i386 arch, apt update, install base packages
#       (mingw-w64, wine/wine32, flameshot, seclists)
#   2.  Decompress rockyou.txt
#   3.  Create CTF folder tree and toolies folder tree
#   4.  Python2 virtualenv at ~/venvs/py2
#   5.  Penelope (git clone + symlink to /usr/local/bin/penelope)
#   6.  Download common privesc tools into ~/toolies
#   7.  Copy webshells into ~/toolies/webshells
#   8.  Firefox bookmarks (via enterprise policy file)
#   9.  Burp CA cert import
# =============================================================================

# -u: error on unset variables. -o pipefail: a pipeline fails if any stage fails.
# -e is deliberately NOT set: one failed step must not abort the whole setup.
# Failures are collected in FAILED[] and printed at the end instead.
set -uo pipefail

# Prevent apt from stopping to ask interactive questions (config file prompts, etc.)
export DEBIAN_FRONTEND=noninteractive

# --- Refuse to run as root ---------------------------------------------------
# Everything user-specific ($HOME paths, ~/CTF, ~/toolies) would end up under
# /root instead of the real user. sudo is called only where needed.
if [ "$(id -u)" -eq 0 ]; then
  echo "[!] Run as a normal user, not root (paths depend on it)." >&2
  exit 1
fi

# --- Paths used throughout ---------------------------------------------------
H="$HOME"
TOOLIES="$H/toolies"   # tool binaries/scripts to transfer to targets
CTF="$H/CTF"           # per-box working directories
VENVS="$H/venvs"       # python virtualenvs
FAILED=()              # human-readable list of steps that failed

# =============================================================================
# Helper functions
# =============================================================================

# info MSG - print a blue section header.
info() { printf '\n\033[1;34m[*]\033[0m %s\n' "$*"; }

# warn MSG - print a yellow warning AND record it for the end-of-run summary.
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; FAILED+=("$*"); }

# have CMD - true if CMD exists on PATH.
have() { command -v "$1" >/dev/null 2>&1; }

# write_firefox_policy [CERT_PATH]
#   Generate Firefox ESR's enterprise policy file containing:
#     - the CTF bookmarks (toolbar folder "CTF")
#     - optionally, the Burp CA cert (if CERT_PATH given), so Firefox trusts
#       Burp without manual import
#   Firefox only reads ONE policies.json, so bookmarks and cert are written
#   together; calling this again with a cert path rewrites the whole file.
#   Python is used to emit valid JSON rather than hand-writing it in bash.
write_firefox_policy() {
  local cert="${1:-}"
  sudo mkdir -p /usr/lib/firefox-esr/distribution
  CERT="$cert" python3 - <<'PY' | sudo tee /usr/lib/firefox-esr/distribution/policies.json >/dev/null
import json, os

# (title, url) - edit this list to change the bookmarks
bm = [
 ("explainshell", "https://explainshell.com/"),
 ("RevShells", "https://www.revshells.com/"),
 ("GTFOBins", "https://gtfobins.github.io/"),
 ("LOLBAS", "https://lolbas-project.github.io/"),
 ("HackTricks", "https://book.hacktricks.wiki/"),
 ("CyberChef", "https://gchq.github.io/CyberChef/"),
 ("CrackStation", "https://crackstation.net/"),
 ("Exploit-DB", "https://www.exploit-db.com/"),
 ("PayloadsAllTheThings", "https://github.com/swisskyrepo/PayloadsAllTheThings"),
 ("HackTricks Cloud", "https://cloud.hacktricks.wiki/"),
 ("PortSwigger Academy", "https://portswigger.net/web-security"),
 ("WADComs", "https://wadcoms.github.io/"),
 ("CVE Details", "https://www.cvedetails.com/"),
 ("Hacker Recipes", "https://www.thehacker.recipes/"),
]

pol = {"policies": {
  "Bookmarks": [{"Title": t, "URL": u, "Placement": "toolbar", "Folder": "CTF"} for t, u in bm],
}}

# Only include the cert section when a cert path was passed in
cert = os.environ.get("CERT")
if cert:
    pol["policies"]["Certificates"] = {
        "ImportEnterpriseRoots": True,  # also trust the system CA store
        "Install": [cert],              # explicitly install the Burp CA
    }
print(json.dumps(pol, indent=2))
PY
}

# burp_cert
#   Download Burp's CA cert from the running proxy, convert DER -> PEM, add it
#   to the system trust store, and add it to the Firefox policy.
#   Requires Burp to be running with its proxy listener on 127.0.0.1:8080
#   (the cert is served at http://127.0.0.1:8080/cert).
burp_cert() {
  info "Burp CA certificate"
  mkdir -p "$TOOLIES/burp"
  if curl -fsS -m 5 -o /tmp/cacert.der http://127.0.0.1:8080/cert; then
    # Burp serves DER; the system store needs PEM with a .crt extension
    openssl x509 -inform DER -in /tmp/cacert.der -out "$TOOLIES/burp/burp.crt" \
      && sudo cp "$TOOLIES/burp/burp.crt" /usr/local/share/ca-certificates/burp.crt \
      && sudo update-ca-certificates >/dev/null \
      && write_firefox_policy "$TOOLIES/burp/burp.crt" \
      && echo "    Burp CA installed (system store + Firefox policy)." \
      || warn "Burp cert conversion/install failed"
  else
    warn "Burp not listening on 127.0.0.1:8080; start Burp, then run: $0 burp-cert"
  fi
}

# =============================================================================
# Single-purpose mode: ./kali-setup.sh burp-cert
# =============================================================================
# Lets you redo only the cert import after starting Burp, skipping everything else.
if [ "${1:-}" = "burp-cert" ]; then
  burp_cert
  exit 0
fi

# =============================================================================
# 0. sudo keep-alive
# =============================================================================
# Ask for the sudo password once up front, then refresh the sudo timestamp in
# the background every 50s so long steps (pyenv build, apt) never re-prompt.
info "sudo"
sudo -v || exit 1
( while true; do sudo -n true; sleep 50; kill -0 "$$" 2>/dev/null || exit; done ) 2>/dev/null &
SUDO_KEEPALIVE=$!
# Stop the keep-alive loop when the script exits (normally or on error).
trap 'kill $SUDO_KEEPALIVE 2>/dev/null' EXIT

# =============================================================================
# 1. i386 architecture + base packages
# =============================================================================
# i386 must be enabled BEFORE apt update so wine32:i386 is resolvable.
# Packages:
#   mingw-w64        - Windows cross-compiler (x86_64-w64-mingw32-gcc etc.)
#   wine, wine32     - run/test Windows binaries (32-bit support needs i386 arch)
#   flameshot        - screenshot tool
#   seclists         - wordlists, installed to /usr/share/seclists
#   build-essential, git, curl, wget - used by later steps
info "Architecture i386 + apt update + base packages"
sudo dpkg --add-architecture i386
sudo apt-get update -y
sudo apt-get install -y \
  git curl wget ca-certificates build-essential python3 python3-pip python3-venv \
  mingw-w64 wine wine32:i386 flameshot seclists \
  || warn "Some base apt packages failed to install"

# =============================================================================
# 2. rockyou.txt
# =============================================================================
# Kali ships it gzipped. Only decompress if the .gz exists and the .txt does
# not, so re-runs don't error.
info "rockyou"
if [ -f /usr/share/wordlists/rockyou.txt.gz ] && [ ! -f /usr/share/wordlists/rockyou.txt ]; then
  (cd /usr/share/wordlists/ && sudo gzip -d rockyou.txt.gz) || warn "rockyou decompress failed"
fi

# =============================================================================
# 3. Directory layout
# =============================================================================
#   ~/CTF/{HTB,THM,PG,Other}   per-platform parents
#   ~/toolies/{linux,windows,web,burp,misc}   transfer tools, sorted by target
#   ~/venvs                    virtualenvs
info "Directory layout"
mkdir -p "$CTF"/{HTB,THM,PG,Other}
mkdir -p "$TOOLIES"/{linux,windows,web,burp,misc} "$VENVS"

# =============================================================================
# 4. Python 2 virtualenv  ->  ~/venvs/py2
# =============================================================================
# Activate with: source ~/venvs/py2/bin/activate
# Python 2 is removed from current Debian/Kali, so resolution order is:
#   a) python2 already on PATH
#   b) python2 available via apt
#   c) build 2.7.18 with pyenv (slow; the ssl module may fail on OpenSSL 3)
# Modern virtualenv cannot run under py2, so virtualenv 16.7.10 (the last
# series that supports py2 as host) is pinned.
info "Python2 virtualenv (~/venvs/py2)"
PY2=""
if have python2; then
  PY2="$(command -v python2)"
elif apt-cache show python2 >/dev/null 2>&1 && sudo apt-get install -y python2; then
  PY2="$(command -v python2)"
else
  info "python2 not in apt; building 2.7.18 via pyenv (slow)"
  # Build dependencies for compiling CPython
  sudo apt-get install -y make libssl-dev zlib1g-dev libbz2-dev libreadline-dev libsqlite3-dev \
    libncursesw5-dev xz-utils tk-dev libffi-dev liblzma-dev
  if [ ! -d "$H/.pyenv" ]; then curl -fsSL https://pyenv.run | bash || warn "pyenv install failed"; fi
  if [ -x "$H/.pyenv/bin/pyenv" ]; then
    # -s: skip if 2.7.18 is already built
    "$H/.pyenv/bin/pyenv" install -s 2.7.18 && PY2="$H/.pyenv/versions/2.7.18/bin/python"
  fi
fi

if [ -n "$PY2" ]; then
  # Ensure pip exists for python2 (apt python2 often ships without it)
  if ! "$PY2" -m pip --version >/dev/null 2>&1; then
    curl -fsSL https://bootstrap.pypa.io/pip/2.7/get-pip.py -o /tmp/get-pip2.py \
      && "$PY2" /tmp/get-pip2.py --user || warn "pip for python2 failed"
  fi
  "$PY2" -m pip install --user 'virtualenv==16.7.10' \
    && "$PY2" -m virtualenv "$VENVS/py2" \
    || warn "python2 virtualenv creation failed"
else
  warn "python2 unavailable; ~/venvs/py2 not created"
fi

# =============================================================================
# 5. Penelope (reverse shell handler)
# =============================================================================
# Cloned into ~/toolies and symlinked so `penelope` works from anywhere.
info "Penelope"
if [ ! -d "$TOOLIES/penelope" ]; then
  git clone --depth 1 https://github.com/brightio/penelope "$TOOLIES/penelope" || warn "Penelope clone failed"
fi
if [ -f "$TOOLIES/penelope/penelope.py" ]; then
  chmod +x "$TOOLIES/penelope/penelope.py"
  sudo ln -sf "$TOOLIES/penelope/penelope.py" /usr/local/bin/penelope
fi

# =============================================================================
# 6. Toolies folder contents
# =============================================================================
# Latest-release binaries are fetched via GitHub's stable /releases/latest/download/
# URLs (no API call needed). Kali's bundled Windows binaries (nc.exe, mimikatz,
# etc.) are copied in too. cp -n never overwrites existing files.
info "Toolies"
dl() { wget -q "$1" -O "$2" || warn "download failed: $1"; }   # dl URL DEST

dl https://github.com/peass-ng/PEASS-ng/releases/latest/download/linpeas.sh      "$TOOLIES/linux/linpeas.sh"
dl https://github.com/peass-ng/PEASS-ng/releases/latest/download/winPEASx64.exe  "$TOOLIES/windows/winPEASx64.exe"
dl https://github.com/peass-ng/PEASS-ng/releases/latest/download/winPEASx86.exe  "$TOOLIES/windows/winPEASx86.exe"
dl https://github.com/DominicBreuker/pspy/releases/latest/download/pspy64        "$TOOLIES/linux/pspy64"
dl https://github.com/DominicBreuker/pspy/releases/latest/download/pspy32        "$TOOLIES/linux/pspy32"
chmod +x "$TOOLIES"/linux/* 2>/dev/null

[ -d /usr/share/windows-resources/binaries ] && cp -rn /usr/share/windows-resources/binaries "$TOOLIES/windows/" 2>/dev/null
[ -d /usr/share/windows-resources/mimikatz ] && cp -rn /usr/share/windows-resources/mimikatz "$TOOLIES/windows/" 2>/dev/null

# =============================================================================
# 7. Webshells -> ~/toolies/webshells
# =============================================================================
# Local copy of Kali's webshell collection for easy access and backup.
# Kali's directory is usually /usr/share/webshells; /usr/share/shells is also
# handled in case it exists. Missing ones are skipped.
info "Copy webshells to ~/toolies/webshells"
mkdir -p "$TOOLIES/webshells"
for d in /usr/share/webshells /usr/share/shells; do
  [ -d "$d" ] && cp -rn "$d"/. "$TOOLIES/webshells/"
done

# =============================================================================
# 8. Firefox bookmarks
# =============================================================================
# Written as an ESR enterprise policy (no cert yet; burp_cert rewrites it with
# the cert later if Burp is running). Bookmarks appear after Firefox restarts.
info "Firefox bookmarks"
write_firefox_policy || warn "Firefox policy write failed"

# =============================================================================
# 9. Burp CA cert
# =============================================================================
# Warns instead of failing if Burp is not running yet; rerun later with:
#   ~/toolies/kali-setup.sh burp-cert
burp_cert

# Keep a copy of this script in ~/toolies so burp-cert mode is easy to re-run.
cp "$0" "$TOOLIES/kali-setup.sh" 2>/dev/null

# =============================================================================
# Summary
# =============================================================================
echo
info "Done."
if [ "${#FAILED[@]}" -gt 0 ]; then
  echo "Issues:"
  printf '  - %s\n' "${FAILED[@]}"
fi