#!/bin/bash

# =====================================================================
# Sliver Server Dependency Manager & Validator
# Purpose: on a fresh Kali box, install everything Sliver needs and
#          confirm the full build + implant-generation toolchain works.
#
#   check       - report what's installed / missing
#   install     - apt-get everything missing (requires sudo)
#   verify      - run real test builds (Go, cross-compile, nasm, msfvenom)
#   install-go  - install upstream Go into /usr/local/go (default: latest)
#   all         - install + verify in one go (requires sudo)
#
# Exit codes are non-zero on any missing/failed REQUIRED dependency.
#
# Pro-Tip if you get a weird error:
#If you get an error you don't understand during install or verify, it's usually because a previous run was interrupted (leaving a dpkg lock) or your Kali /etc/apt/sources.list is misconfigured.
#
#Quick fix for 90% of Kali install issues:
#
#bash
#sudo dpkg --configure -a
#sudo apt-get install -f
#Then run sudo ./sliver-deps.sh install again.
#
#If you get an RPC error inside Sliver later:
#Even if this script passes 100%, if you get an RPC error when generating a payload during the exam, the issue is almost always inside the Sliver server's log file. Keep this command handy:
#
#bash
#tail -f ~/.sliver/logs/sliver.log
# =====================================================================

set -uo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; BLUE='\033[0;34m'; NC='\033[0m'

# Minimum Go version. Sliver wiki: 1.18+ required, 1.20 recommended.
# Confirm against the `go` directive in go.mod for the release you build.
GO_MIN_MAJOR=1
GO_MIN_MINOR=20

# ---------------------------------------------------------
# REQUIRED DEPENDENCIES (all mandatory for this setup)
# ---------------------------------------------------------
# Build toolchain + implant generation/modification tooling.
REQUIRED_PKGS=(
    "golang"                # Go toolchain (upgraded to upstream if too old)
    "build-essential"       # gcc + make: CGO deps and the Makefile
    "git"                   # MUST clone WITH .git (Makefile reads git version)
    "curl"                  # first `make` downloads Sliver's embedded Go assets
    "zip" "unzip"           # asset packing / unpacking
    "sed" "tar"             # used by the Makefile and asset scripts
    "mingw-w64"             # Windows x64/x86 shared-lib + shellcode formats
    "binutils-mingw-w64"
    "g++-mingw-w64"
    "metasploit-framework"  # msfvenom: staging / payload generation
    "nasm"                  # assembler for shellcode/stager tooling
    "protobuf-compiler"     # protoc: regenerating .proto when modifying implants
    "libpcap-dev"           # DNS C2 / packet features
    "libsqlite3-dev"        # embedded SQLite
    "libgmp3-dev"           # crypto math
    "zlib1g-dev"            # archive support
)

# Binaries that must be present and working.
REQUIRED_BINS=(
    "go" "gcc" "make" "git" "curl" "zip"
    "x86_64-w64-mingw32-gcc" "i686-w64-mingw32-gcc"
    "msfvenom" "nasm" "protoc" "python3"
)

# ---------------------------------------------------------
# HELPERS
# ---------------------------------------------------------
print_usage() {
    echo -e "${YELLOW}Usage: sudo $0 [check|install|verify|install-go [version]|all]${NC}"
    echo "  precheck         - Read-only environment check (disk, network, arch) before installing"
    echo "  check            - Check whether all dependencies are installed"
    echo "  install          - Install everything missing (requires sudo)"
    echo "  verify           - Run test builds to confirm the toolchain works"
    echo "  install-go [ver] - Install upstream Go into /usr/local/go (default: latest)"
    echo "  all              - install + verify in one shot (requires sudo)"
    exit 1
}

check_root() {
    if [[ $EUID -ne 0 ]]; then
        echo -e "${RED}[!] This action must be run as root (use sudo).${NC}"
        exit 1
    fi
}

# Run a command in the background while showing a live spinner + elapsed time,
# so slow steps clearly look busy (not frozen). Returns the command's exit code.
#   run_with_spinner "<label>" <command> [args...]
run_with_spinner() {
    local label="$1"; shift
    local spin='|/-\' i=0 start=$SECONDS rc
    ( "$@" ) &>/dev/null &
    local pid=$!
    while kill -0 "$pid" 2>/dev/null; do
        i=$(( (i + 1) % 4 ))
        printf "\r  %s... %c  (%ds, please wait — do NOT press Ctrl+C)" \
               "$label" "${spin:$i:1}" "$((SECONDS - start))"
        sleep 1
    done
    wait "$pid"; rc=$?
    printf "\r\033[K"   # clear the spinner line
    return $rc
}

# Sets GO_VER; returns 0 if >= minimum, 1 if too old, 2 if unparseable.
go_version_ok() {
    local major minor
    GO_VER=$(go version 2>/dev/null | awk '{print $3}' | sed 's/^go//')
    major=$(printf '%s' "$GO_VER" | cut -d. -f1 | tr -cd '0-9')
    minor=$(printf '%s' "$GO_VER" | cut -d. -f2 | tr -cd '0-9')   # tolerate rc/beta
    [ -n "$major" ] || return 2
    [ -n "$minor" ] || minor=0
    if [ "$major" -gt "$GO_MIN_MAJOR" ]; then return 0; fi
    if [ "$major" -eq "$GO_MIN_MAJOR" ] && [ "$minor" -ge "$GO_MIN_MINOR" ]; then return 0; fi
    return 1
}

# Resolve + install upstream Go into /usr/local/go.
# Usage: install_go_upstream [version]   (go1.24.7 or 1.24.7; default: latest)
install_go_upstream() {
    check_root
    local want="${1:-latest}" goarch tarball url tmp sum_want sum_got

    command -v curl      &>/dev/null || { echo -e "${RED}[!] curl required: apt-get install curl${NC}"; return 1; }
    command -v sha256sum &>/dev/null || { echo -e "${RED}[!] sha256sum required (coreutils).${NC}"; return 1; }

    case "$(uname -m)" in
        x86_64|amd64)  goarch="amd64"  ;;
        aarch64|arm64) goarch="arm64"  ;;
        armv6l|armv7l) goarch="armv6l" ;;
        i686|i386)     goarch="386"    ;;
        *) echo -e "${RED}[!] Unsupported architecture: $(uname -m)${NC}"; return 1 ;;
    esac

    if [ "$want" = "latest" ]; then
        echo -e "${YELLOW}[*] Resolving latest stable Go...${NC}"
        want=$(curl -fsSL "https://go.dev/VERSION?m=text" | head -n1)
        [ -n "$want" ] || { echo -e "${RED}[!] Could not resolve latest Go (network/proxy?).${NC}"; return 1; }
    fi
    [[ "$want" == go* ]] || want="go${want}"

    tarball="${want}.linux-${goarch}.tar.gz"
    url="https://go.dev/dl/${tarball}"
    tmp=$(mktemp -d) || { echo -e "${RED}[!] mktemp failed.${NC}"; return 1; }
    trap 'rm -rf "$tmp"' RETURN

    echo -e "${YELLOW}[*] Downloading ${tarball}...${NC}"
    curl -fSL -o "$tmp/$tarball" "$url" || { echo -e "${RED}[!] Download failed: $url${NC}"; return 1; }

    echo -e "${YELLOW}[*] Verifying SHA256...${NC}"
    sum_want=$(curl -fsSL "${url}.sha256" | tr -d '[:space:]')
    sum_got=$(sha256sum "$tmp/$tarball" | awk '{print $1}')
    if [ -z "$sum_want" ] || [ "$sum_want" != "$sum_got" ]; then
        echo -e "${RED}[!] Checksum mismatch — refusing to install.${NC}"
        echo -e "    expected: ${sum_want:-<none>}"
        echo -e "    got:      ${sum_got}"
        return 1
    fi
    echo -e "  ${GREEN}checksum OK${NC}"

    echo -e "${YELLOW}[*] Installing to /usr/local/go (replacing any existing copy)...${NC}"
    rm -rf /usr/local/go
    tar -C /usr/local -xzf "$tmp/$tarball" || { echo -e "${RED}[!] Extraction failed.${NC}"; return 1; }

    cat > /etc/profile.d/go.sh <<'EOF'
# Added by sliver-deps.sh — upstream Go toolchain
export PATH=/usr/local/go/bin:$PATH
export GOPATH="$HOME/go"
export PATH="$PATH:$GOPATH/bin"
EOF
    chmod 0644 /etc/profile.d/go.sh

    echo -e "${GREEN}[+] Installed $(/usr/local/go/bin/go version)${NC}"
    echo -e "${YELLOW}[*] Start a new shell, or run: source /etc/profile.d/go.sh${NC}"
}

# ---------------------------------------------------------
# ACTION: PRECHECK  (read-only; no root needed)
# ---------------------------------------------------------
# Catches the common fresh-VM blockers BEFORE you start installing:
# not Debian/Kali, unsupported arch, too little disk, or no network.
action_precheck() {
    echo -e "${YELLOW}[*] Pre-flight environment check (read-only)...${NC}"
    local problems=0 warns=0

    # 1. Package manager present
    if command -v apt-get &>/dev/null; then
        echo -e "  [${GREEN}OK${NC}] apt-get present"
    else
        echo -e "  [${RED}FAIL${NC}] apt-get not found — this script targets Debian/Kali"
        problems=$((problems+1))
    fi

    # 2. Architecture (upstream Go + cross-compilers)
    case "$(uname -m)" in
        x86_64|amd64|aarch64|arm64)
            echo -e "  [${GREEN}OK${NC}] architecture $(uname -m) supported" ;;
        *)
            echo -e "  [${YELLOW}WARN${NC}] architecture $(uname -m) is unusual — Go mapping may not fit"
            warns=$((warns+1)) ;;
    esac

    # 3. Disk space on / (Metasploit alone is >1GB; whole set needs headroom)
    local avail_kb avail_gb
    avail_kb=$(df -Pk / 2>/dev/null | awk 'NR==2{print $4}')
    if [ -n "${avail_kb:-}" ]; then
        avail_gb=$(( avail_kb / 1024 / 1024 ))
        if [ "$avail_kb" -lt 2097152 ]; then          # < 2 GB
            echo -e "  [${RED}FAIL${NC}] only ${avail_gb}GB free on / — need ~5GB (Metasploit >1GB + toolchain)"
            problems=$((problems+1))
        elif [ "$avail_kb" -lt 5242880 ]; then        # < 5 GB
            echo -e "  [${YELLOW}WARN${NC}] ${avail_gb}GB free on / — tight; 5GB+ recommended"
            warns=$((warns+1))
        else
            echo -e "  [${GREEN}OK${NC}] ${avail_gb}GB free on /"
        fi
    else
        echo -e "  [${YELLOW}WARN${NC}] could not read disk space"
        warns=$((warns+1))
    fi

    # 4. Network reachability (bash /dev/tcp — works before curl is installed)
    local hp host port
    for hp in http.kali.org:80 go.dev:443; do
        host="${hp%:*}"; port="${hp##*:}"
        if timeout 8 bash -c ": < /dev/tcp/${host}/${port}" 2>/dev/null; then
            echo -e "  [${GREEN}OK${NC}] reachable: ${hp}"
        else
            echo -e "  [${YELLOW}WARN${NC}] cannot reach ${hp} (proxy/DNS/offline?)"
            warns=$((warns+1))
        fi
    done

    echo ""
    if [ "$problems" -eq 0 ] && [ "$warns" -eq 0 ]; then
        echo -e "${GREEN}[+] Environment looks ready. Next: sudo $0 install${NC}"
    elif [ "$problems" -eq 0 ]; then
        echo -e "${YELLOW}[*] Usable, but $warns warning(s) above — review before install.${NC}"
    else
        echo -e "${RED}[-] $problems blocker(s) found — resolve before installing.${NC}"
    fi

    [ "$problems" -eq 0 ] && return 0 || return 1
}

# ---------------------------------------------------------
# ACTION: CHECK
# ---------------------------------------------------------
action_check() {
    echo -e "${YELLOW}[*] Checking Sliver dependencies...${NC}"
    local missing=0

    for bin in "${REQUIRED_BINS[@]}"; do
        if command -v "$bin" &>/dev/null; then
            if [ "$bin" = "go" ]; then
                if go_version_ok; then
                    echo -e "  [${GREEN}OK${NC}] go ($GO_VER)"
                else
                    echo -e "  [${RED}FAIL${NC}] go (${GO_VER:-?}) older than ${GO_MIN_MAJOR}.${GO_MIN_MINOR}"
                    missing=$((missing+1))
                fi
            else
                echo -e "  [${GREEN}OK${NC}] $bin"
            fi
        else
            echo -e "  [${RED}MISSING${NC}] $bin"
            missing=$((missing+1))
        fi
    done

    echo ""
    if [ "$missing" -eq 0 ]; then
        echo -e "${GREEN}[+] All dependencies present. Run '$0 verify' to test the build pipeline.${NC}"
    else
        echo -e "${RED}[-] $missing dependency(ies) missing/too old. Run: sudo $0 install${NC}"
    fi

    echo -e "${BLUE}[i] When you clone Sliver: keep the .git directory (the Makefile reads the"
    echo -e "    version from git; a 'Download ZIP' breaks the build). The first 'make'"
    echo -e "    downloads Sliver's embedded Go assets — needs network and takes a while.${NC}"

    [ "$missing" -eq 0 ] && return 0 || return 1
}

# ---------------------------------------------------------
# ACTION: INSTALL
# ---------------------------------------------------------
action_install() {
    check_root
    echo -e "${YELLOW}[*] Updating package lists...${NC}"
    apt-get update -y || { echo -e "${RED}[!] apt-get update failed — aborting.${NC}"; exit 1; }

    # Install everything except Metasploit first (fast, visible apt progress)...
    local pkgs_main=()
    for p in "${REQUIRED_PKGS[@]}"; do
        [ "$p" = "metasploit-framework" ] || pkgs_main+=("$p")
    done
    echo -e "${YELLOW}[*] Installing build + implant toolchain packages...${NC}"
    if ! apt-get install -y "${pkgs_main[@]}"; then
        echo -e "${RED}[-] apt install reported errors on core packages. Re-run after fixing.${NC}"
        exit 1
    fi

    # ...then Metasploit on its own, with a clear heads-up (it's the big one).
    echo ""
    echo -e "${YELLOW}[*] Installing metasploit-framework now.${NC}"
    echo -e "${YELLOW}    This is the LARGEST step — often >1GB, so on a slow link it can take"
    echo -e "    several minutes. apt's progress is shown below; do NOT interrupt it.${NC}"
    if ! apt-get install -y metasploit-framework; then
        echo -e "${RED}[-] metasploit-framework failed to install. Confirm the Kali repos are"
        echo -e "    configured, then re-run: sudo $0 install${NC}"
        exit 1
    fi
    echo -e "${GREEN}[+] metasploit-framework installed.${NC}"

    # Guard: apt's golang often lags behind what current Sliver needs.
    echo -e "${YELLOW}[*] Checking Go version...${NC}"
    if command -v go &>/dev/null && go_version_ok; then
        echo -e "${GREEN}[+] Go $GO_VER meets the >= ${GO_MIN_MAJOR}.${GO_MIN_MINOR} requirement.${NC}"
    else
        echo -e "${YELLOW}[!] Go (${GO_VER:-not found}) missing/too old; installing upstream Go...${NC}"
        install_go_upstream latest || \
            echo -e "${RED}[-] Upstream Go install failed — install manually from https://go.dev/dl/${NC}"
    fi

    echo ""
    echo -e "${GREEN}[+] Install complete. Run 'sudo $0 check' then '$0 verify'.${NC}"
}

# ---------------------------------------------------------
# ACTION: VERIFY
# ---------------------------------------------------------
action_verify() {
    echo -e "${YELLOW}[*] Verifying the toolchain with real test builds...${NC}"
    local failed=0 tmp
    tmp=$(mktemp -d) || { echo -e "${RED}[!] mktemp failed.${NC}"; exit 1; }
    trap 'rm -rf "$tmp"' RETURN

    echo -n "  Go compiler... "
    printf 'package main\nimport "fmt"\nfunc main(){ fmt.Println("ok") }\n' > "$tmp/t.go"
    if command -v go &>/dev/null && go build -o "$tmp/t_go" "$tmp/t.go" &>/dev/null; then
        echo -e "${GREEN}OK${NC}"; else echo -e "${RED}FAIL${NC}"; failed=$((failed+1)); fi

    echo -n "  Native gcc (CGO)... "
    printf '#include <stdio.h>\nint main(){ return 0; }\n' > "$tmp/t.c"
    if command -v gcc &>/dev/null && gcc "$tmp/t.c" -o "$tmp/t_c" &>/dev/null; then
        echo -e "${GREEN}OK${NC}"; else echo -e "${RED}FAIL${NC}"; failed=$((failed+1)); fi

    echo -n "  MinGW x86_64 cross-compiler... "
    if command -v x86_64-w64-mingw32-gcc &>/dev/null && \
       x86_64-w64-mingw32-gcc "$tmp/t.c" -o "$tmp/t64.exe" &>/dev/null; then
        echo -e "${GREEN}OK${NC}"; else echo -e "${RED}FAIL${NC}"; failed=$((failed+1)); fi

    echo -n "  MinGW i686 cross-compiler... "
    if command -v i686-w64-mingw32-gcc &>/dev/null && \
       i686-w64-mingw32-gcc "$tmp/t.c" -o "$tmp/t32.exe" &>/dev/null; then
        echo -e "${GREEN}OK${NC}"; else echo -e "${RED}FAIL${NC}"; failed=$((failed+1)); fi

    echo -n "  NASM assembler... "
    printf 'section .text\nglobal _start\n_start:\n  ret\n' > "$tmp/t.asm"
    if command -v nasm &>/dev/null && nasm -f elf64 "$tmp/t.asm" -o "$tmp/t.o" &>/dev/null; then
        echo -e "${GREEN}OK${NC}"; else echo -e "${RED}FAIL${NC}"; failed=$((failed+1)); fi

    echo -n "  protoc... "
    if command -v protoc &>/dev/null && protoc --version &>/dev/null; then
        echo -e "${GREEN}OK${NC} ($(protoc --version 2>/dev/null))"
    else echo -e "${RED}FAIL${NC}"; failed=$((failed+1)); fi

    # msfvenom: the FIRST run initialises the Metasploit database and loads all
    # modules — expect 60-90s on that line. The spinner shows it's still working.
    if command -v msfvenom &>/dev/null; then
        if run_with_spinner "msfvenom generation (first run initialises Metasploit, ~60-90s)" \
               msfvenom -p windows/x64/exec CMD=calc.exe -f exe -o "$tmp/m.exe"; then
            echo -e "  msfvenom generation... ${GREEN}OK${NC}"
        else
            echo -e "  msfvenom generation... ${RED}FAIL${NC}"; failed=$((failed+1))
        fi
    else
        echo -e "  msfvenom generation... ${RED}FAIL${NC} (msfvenom not found)"; failed=$((failed+1))
    fi

    echo ""
    if [ "$failed" -eq 0 ]; then
        echo -e "${GREEN}[+] Verification SUCCESSFUL — build + implant generation toolchain is ready.${NC}"
    else
        echo -e "${RED}[-] $failed check(s) failed. Fix before relying on it for the exam.${NC}"
    fi

    [ "$failed" -eq 0 ] && return 0 || return 1
}

# ---------------------------------------------------------
# MAIN
# ---------------------------------------------------------
if [ $# -eq 0 ]; then
    print_usage
fi

case "$1" in
    precheck)   action_precheck ;;
    check)      action_check ;;
    install)    action_install ;;
    verify)     action_verify ;;
    install-go) install_go_upstream "${2:-latest}" ;;
    all)        action_install && action_verify ;;
    *)          print_usage ;;
esac
