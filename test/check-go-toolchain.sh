#!/bin/bash
set -euo pipefail

mock_dir="$(mktemp -d "$TMPDIR/bms-go-check.XXXXXX")"
trap 'rm -rf "$mock_dir"' EXIT
cat > "$mock_dir/go" <<'SH'
#!/bin/sh
printf '%s\n' "$GO_VERSION_RESULT"
SH
chmod +x "$mock_dir/go"

check() {
    local want="$1" version="$2" binary="${3:-}"
    local result=0
    PATH="$mock_dir:$PATH" GO_VERSION_RESULT="$version" \
        bash deploy/check-go-toolchain.sh ${binary:+"$binary"} > "$mock_dir/out" 2>&1 || result=$?
    if [[ "$want" == pass && "$result" != 0 || "$want" == fail && "$result" == 0 ]]; then
        echo "toolchain check $want for $version, got exit $result" >&2
        cat "$mock_dir/out" >&2
        exit 1
    fi
}

check fail 'go version go1.26.11 linux/amd64'
check pass 'go version go1.26.12 linux/amd64'
check fail 'go version go1.27.4 linux/amd64'
check pass 'go version go1.27.5 linux/amd64'
check pass 'go version go1.28.0 linux/amd64'
check fail 'go version devel go1.28.0 linux/amd64'
check fail 'go version unknown linux/amd64'
check fail '/agent: go1.26.11' /agent
check fail '/tmp/go1.26.12/agent: go1.26.11' /tmp/go1.26.12/agent
check pass '/agent: go1.26.12' /agent
echo 'Go toolchain floor: PASS'
