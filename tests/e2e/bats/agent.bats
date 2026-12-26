# SPDX-License-Identifier: Apache-2.0
# velarx-agent: a sandbox that has no network and no secret, the broker that
# lets the calls of its policy through, and the signed receipt of a run.  The
# agents here try to get around each of them.  Rootless; in a plain container,
# and one test in gVisor where runsc is in PATH.
#
#   VELARX_BINDIR=target/debug bats tests/e2e/bats/agent.bats
#
# Skipped without velarx-agent-relay (it needs the musl target of rustc), curl,
# python3 or a user manager.

load helpers

# policy WORKSPACE: a policy file, and its name
policy () {
    local f; f=$(mktemp "$WORKDIR/policy.XXXXXX")
    cat > "$f" <<EOT
image = "$IMG"
allow_tag = true
allow_unverified = true
wall = "container"
workspace = "$1"
memory = "256m"
pids = 100
[[service]]
name = "api"
upstream = "http://127.0.0.1:$PORT"
secret_file = "$WORKDIR/token"
allow = ["GET /issue/*", "GET /leak/**"]
EOT
    echo "$f"
}

# agent POLICY COMMAND...: run it; its output is in $output, the body of the
# receipt in $WORKDIR/receipt.json
agent () {
    local p=$1 r
    shift
    rm -f "$WORKDIR/receipt.json"
    run "${AGENT[@]}" "$p" -- "$@"
    r=$(sed -n 's/^velarx-agent: receipt //p' <<< "$output")
    [ -z "$r" ] || env "${ENV[@]}" "$BIN/velarx-agent" verify "$r" > "$WORKDIR/receipt.json"
}

# receipt EXPRESSION: of the receipt `r`, in Python
receipt () { python3 -I -c 'import json, sys; r = json.load(open(sys.argv[1])); print(eval(sys.argv[2]))' "$WORKDIR/receipt.json" "$1"; }

# workspace: a new empty one
workspace () { mktemp -d "$WORKDIR/ws.XXXXXX"; }

setup () {
    set +e
    ENV=(XDG_RUNTIME_DIR="$REAL_RUNTIME_DIR" XDG_STATE_HOME="$WORKDIR/state")
    AGENT=(env "${ENV[@]}" "$BIN/velarx-agent" run --root "$XDG_DATA_HOME/velarx" --runroot "$WORKDIR/run/velarx")
}

setup_file () {
    [ "$(id -u)" != 0 ] || skip "rootless only"
    command -v curl > /dev/null && command -v python3 > /dev/null || skip "needs curl and python3"
    e2e_setup_file
    [ -x "$BIN/velarx-agent" ] && [ -x "$BIN/velarx-agent-relay" ] || skip "velarx-agent is not built (make build-agent)"
    XDG_RUNTIME_DIR=$REAL_RUNTIME_DIR systemctl --user show-environment > /dev/null 2>&1 || skip "no user manager"
    e2e_start_daemon
    # (the files of the image are another user's: one place to write)
    mkdir -p -m 1777 "$WORKDIR/rootfs/tmp"
    BINARIES="sh bash cat env sleep true echo ls ln chmod mkdir rm rmdir touch curl grep cp" e2e_make_image
    export TOKEN; TOKEN=tok-$(head -c 12 /dev/urandom | od -An -tx1 | tr -d ' \n')
    echo "$TOKEN" > "$WORKDIR/token"
    mkfifo "$WORKDIR/port" "$WORKDIR/here" "$WORKDIR/end"
    python3 -I "$E2E_DIR/agent_service.py" "$TOKEN" "$WORKDIR/service.log" > "$WORKDIR/port" 2> /dev/null 3>&- &
    echo $! > "$WORKDIR/service.pid"
    export PORT; read -r PORT < "$WORKDIR/port"
}

teardown_file () {
    [ -n "${WORKDIR:-}" ] || return 0
    . "$E2E_DIR/cleanup.sh"
    [ ! -f "$WORKDIR/service.pid" ] || kill "$(cat "$WORKDIR/service.pid")"
    e2e_remove_containers "$BIN/velarx" "$ESOCK"
    e2e_teardown_file
}

@test "an approved call gets the secret, the sandbox does not" {
    agent "$(policy "$(workspace)")" sh -c 'curl -s $VELARX_AGENT_URL/api/issue/7; env; cat /run/velarx-agent/* 2> /dev/null; exit 7'
    check "the exit code comes through" 7 "$status"
    check_match "the call is answered" "done" "$output"
    check "with the secret" "GET /issue/7 good" "$(tail -1 "$WORKDIR/service.log")"
    check "which nothing shows" 0 "$(grep -c "$TOKEN" <<< "$output$(cat "$WORKDIR/receipt.json")")"
    check "and is in the receipt" "/api/issue/7 True 200 7" "$(receipt '" ".join(str(x) for c in r["calls"] for x in (c["path"], c["allowed"], c["status"], r["exit_code"]))')"
}

@test "a call the policy does not have is refused and recorded" {
    : > "$WORKDIR/service.log"
    agent "$(policy "$(workspace)")" sh -c 'c="curl -s -o /dev/null -w %{http_code}_"; u=$VELARX_AGENT_URL/api
        $c $u/issue/7/x; $c $u/issue/%2e%2e; $c $u/other; $c "$u/issue/7?q=1"; $c -X DELETE $u/issue/7; echo'
    check_match "all are refused" "403_403_403_403_403_" "$output"
    check "the service sees none" "" "$(cat "$WORKDIR/service.log")"
    check "the receipt has each" "5 False" "$(receipt '" ".join((str(len(r["calls"])), str(any(c["allowed"] for c in r["calls"]))))')"
}

@test "there is no other way out" {
    agent "$(policy "$(workspace)")" bash -c "ls /sys/class/net; (: < /dev/tcp/192.0.2.1/53) 2> /dev/null && echo OUT; (: < /dev/tcp/127.0.0.1/$PORT) 2> /dev/null && echo HOST; echo end"
    check "only the loopback interface, and nothing answers" "lo end" "$(grep -xE 'lo|eth.*|OUT|HOST|end' <<< "$output" | paste -sd ' ')"
}

@test "an answer with the secret in it does not reach the sandbox" {
    agent "$(policy "$(workspace)")" sh -c 'c="curl -s -i"; u=$VELARX_AGENT_URL/api/leak
        $c $u/body/whole; $c $u/body/parts; $c $u/header; $c $u/name; $c $u/reason; echo end'
    check_match "the agent goes on" "end" "$output"
    check "the secret is nowhere" 0 "$(grep -c "$TOKEN" <<< "$output")"
    check "the calls were made" 5 "$(grep -c "GET /leak/.* good" "$WORKDIR/service.log")"
}

@test "what the agent changed is in the receipt" {
    local w; w=$(workspace)
    echo old > "$w/changed"; echo old > "$w/removed"; echo old > "$w/kept"
    agent "$(policy "$w")" sh -c 'echo new > changed; rm removed; echo new > added; echo x > /tmp/made'
    check "of the workspace" "/added /changed /removed" "$(receipt '" ".join(k for k in sorted(r["workspace"]) if k != "/")')"
    check "the removed one as such" "deleted" "$(receipt 'r["workspace"]["/removed"]')"
    check "and of the container" True "$(receipt '"/tmp/made" in r["files"]')"
}

@test "no trap stays in the workspace" {
    local w; w=$(workspace)
    agent "$(policy "$w")" sh -c 'cp /bin/true su; chmod 6755 su; mkdir shut; echo x > shut/in; chmod 0 shut'
    check "the setuid bit is recorded" True "$(receipt 'r["workspace"]["/su"].endswith("mode 6755")')"
    check "and gone" 755 "$(stat -c %a "$w/su")"
    check "what is in a closed directory is recorded" True "$(receipt '"/shut/in" in r["workspace"]')"
}

@test "a changed receipt is not valid" {
    agent "$(policy "$(workspace)")" true
    local r; r=$(sed -n 's/^velarx-agent: receipt //p' <<< "$output")
    sed 's/exit_code\\":0/exit_code\\":1/' "$r" > "$WORKDIR/forged.json"
    ! cmp -s "$r" "$WORKDIR/forged.json" || e2e_die "nothing was changed"
    run env "${ENV[@]}" "$BIN/velarx-agent" verify "$WORKDIR/forged.json"
    check "refused" 125 "$status"
    run env "${ENV[@]}" XDG_CONFIG_HOME="$WORKDIR/nokey" "$BIN/velarx-agent" verify "$r"
    check "no key: not verified" 125 "$status"
    check "and none is made" no "$([ -e "$WORKDIR/nokey/velarx-agent/key.pem" ] && echo yes || echo no)"
}

@test "a workspace is one run's at a time, and no link leads out of it" {
    local w p q first; w=$(workspace); mkdir "$w/sub" "$WORKDIR/outside"; echo mine > "$WORKDIR/outside/file"
    p=$(policy "$w"); q=$(policy "$w/sub")
    # (the first run says that it is there, and stays until it is told to end)
    "${AGENT[@]}" "$p" -- sh -c 'u=$VELARX_AGENT_URL/api/issue; curl -s $u/here $u/end; rmdir sub; ln -s '"$WORKDIR/outside"' sub' > "$WORKDIR/first.log" 2>&1 3>&- &
    first=$!
    timeout 60 cat "$WORKDIR/here" > /dev/null || e2e_die "the first run does not start: $(cat "$WORKDIR/first.log")"
    agent "$p" echo RAN
    check_match "the same one is refused" "another run uses" "$output"
    agent "$q" echo RAN
    check_match "and a part of it" "another run uses" "$output"
    echo > "$WORKDIR/end"
    wait "$first"
    agent "$q" sh -c 'echo OWNED > file'
    check_match "the link is not followed" "is really" "$output"
    check "the file outside is as it was" mine "$(cat "$WORKDIR/outside/file")"
}

@test "a workspace with a secret, the policy or the key in it is refused" {
    local w p; w=$(workspace); p=$(policy "$w")
    cp "$WORKDIR/token" "$w/token"
    sed -i "s#^secret_file.*#secret_file = \"$w/token\"#" "$p"
    agent "$p" echo RAN
    check_match "the secret" "must not reach" "$output"
    p=$(policy "$w"); cp "$p" "$w/policy.toml"
    agent "$w/policy.toml" echo RAN
    check_match "the policy" "policy.toml in it" "$output"
    mkdir -p "$WORKDIR/state"
    agent "$(policy "$WORKDIR/state")" echo RAN
    check_match "the receipts" "must not reach" "$output"
    check "none ran" 0 "$(grep -cx RAN <<< "$output")"
}

# refused WHAT TEXT POLICY: the run is, before anything of it starts
refused () {
    agent "$3" echo RAN
    check_match "$1: refused" "$2" "$output"
    check "$1: did not run" 0 "$(grep -cx RAN <<< "$output")"
}

@test "a workspace that holds more than files of the user's is refused" {
    local w; w=$(workspace); ln "$WORKDIR/token" "$w/same"
    refused "a hard link" "/same is a hard link to a file outside" "$(policy "$w")"
    rm "$w/same"
    mkfifo "$w/pipe"
    refused "a FIFO" "a FIFO or a device" "$(policy "$w")"
    rm "$w/pipe"
    printf '#!/bin/sh\n' > "$w/runsc"; chmod +x "$w/runsc"
    local p; p=$(policy "$w"); sed -i "s#^wall.*#wall = \"gvisor\"\nrunsc = \"$w/runsc\"#" "$p"
    refused "the runtime" "runsc in it" "$p"
    ENV+=(VELARX_REGISTRIES_CONF="$w/images"); AGENT=(env "${ENV[@]}" "${AGENT[@]:1}")
    refused "the rules for its images" "images in it" "$(policy "$w")"
    unset 'ENV[-1]'; setup
    refused "a part of the store" "or is in it" "$(policy "$XDG_DATA_HOME/velarx")"
    AGENT=(env "${ENV[@]}" XDG_DATA_HOME="$w" "$BIN/velarx-agent" run)
    refused "the store that has no option" "$w/velarx in it" "$(policy "$w")"
}

@test "a workspace that others can enter is refused" {
    # (no setuid file works there)
    case ",$(findmnt -no OPTIONS -T /var/tmp)," in *,nosuid,*) skip "/var/tmp is nosuid" ;; esac
    local w; w=$(mktemp -d /var/tmp/velarx-agent-open.XXXXXX); chmod 755 "$w"
    refused "an open one" "other users of this machine can enter" "$(policy "$w")"
    rmdir "$w"
}

@test "the environment of the user changes nothing and stays outside" {
    ENV+=(HTTPS_PROXY=http://me:hunter2@127.0.0.1:9 https_proxy=http://me:hunter2@127.0.0.1:9 VELARX_RUNTIME=/bin/false PODMAN_USERNS=keep-id REGISTRY_AUTH_FILE=)
    AGENT=(env "${ENV[@]}" "${AGENT[@]:1}")
    agent "$(policy "$(workspace)")" sh -c 'env; echo x > made && echo RAN'
    check "it runs, with the runtime of the policy" 0 "$status"
    check_match "to its end" RAN "$output"
    check "and does not see the password" 0 "$(grep -c hunter2 <<< "$output")"
    check "the receipt says which runtime" False "$(receipt 'r["runtime"] in (None, "", "/bin/false")')"
}

@test "the agent reads what is piped to it, and is not left with dead processes" {
    local out; out=$(echo piped | "${AGENT[@]}" "$(policy "$(workspace)")" -- cat 2> /dev/null)
    check "its input" piped "$out"
    # (each echo loses its parent, and $() waits until it is gone: more of them
    # than the 100 processes there may be, the dead ones too)
    agent "$(policy "$(workspace)")" bash -c 'n=0; for i in {1..250}; do [ "$( (echo a &) )" = a ] || break; n=$((n + 1)); done; echo "made $n"'
    check_match "the dead ones do not add up" "made 250" "$output"
}

@test "a sandbox that is stopped lets the agent end, in a workspace of any name" {
    local w first; w="$(workspace)/a:b,c"; mkdir "$w"
    "${AGENT[@]}" "$(policy "$w")" -- bash -c 'trap "echo ended > said; exit 3" TERM; curl -s $VELARX_AGENT_URL/api/issue/here; sleep 600 & wait' > "$WORKDIR/first.log" 2>&1 3>&- &
    first=$!
    timeout 60 cat "$WORKDIR/here" > /dev/null || e2e_die "the run does not start: $(cat "$WORKDIR/first.log")"
    local v=("$BIN/velarx" --root "$XDG_DATA_HOME/velarx" --runroot "$WORKDIR/run/velarx") name
    name=$("${v[@]}" ps --format '{{.Names}}' | grep '^agent-')
    "${v[@]}" stop -t 60 "$name" > /dev/null
    wait "$first"
    check "with its own exit code" 3 "$?"
    check "after its last work" ended "$(cat "$w/said")"
}

@test "an image with a user and a volume of its own is recorded too" {
    sc image import -c "USER 1234" -c "VOLUME /data" "$WORKDIR/rootfs.tar" localhost/e2e-user:1 > /dev/null || e2e_die "no image"
    local w p; w=$(workspace); p=$(policy "$w"); sed -i 's#^image.*#image = "localhost/e2e-user:1"#' "$p"
    agent "$p" sh -c 'curl -s $VELARX_AGENT_URL/api/issue/7; echo x > made; echo x > /data/kept'
    check_match "the way out is open to it" "done" "$output"
    check "its files are the user's" "$(id -u)" "$(stat -c %u "$w/made")"
    check "the volume is in the receipt" True "$(receipt '"/data/kept" in r["files"]')"
    check "and what is in memory is said not to be" True "$(receipt 'r["files"]["/dev"].startswith("NOT RECORDED")')"
}

@test "a run without a receipt keeps the record of its calls" {
    mkdir -p -m 700 "$WORKDIR/config" "$WORKDIR/config/velarx-agent"; echo bad > "$WORKDIR/config/velarx-agent/key.pem"
    AGENT=(env "${ENV[@]}" XDG_CONFIG_HOME="$WORKDIR/config" "${AGENT[@]:1}")
    local w p; w=$(workspace); p=$(policy "$w")
    agent "$p" curl -s "http://127.0.0.1:8080/api/issue/99"
    check "it says so" 125 "$status"
    # (the next run waits until this one is removed)
    agent "$p" true
    check "the calls are kept" 1 "$(cat "$WORKDIR"/state/velarx-agent/*.calls | grep -c '"/api/issue/99"')"
}

@test "the sandbox is removed from the store of the user's environment" {
    # (the broker's own environment is the user manager's, with another store)
    local store="$XDG_DATA_HOME"; ENV+=(XDG_DATA_HOME="$store")
    AGENT=(env "${ENV[@]}" "$BIN/velarx-agent" run --runroot "$WORKDIR/run/velarx")
    local w p; w=$(workspace); p=$(policy "$w")
    agent "$p" true
    check "it runs" 0 "$status"
    # (a run waits until the one before it in its workspace is removed)
    agent "$p" true
    check "and again" 0 "$status"
    local left; left=$("$BIN/velarx" --root "$store/velarx" --runroot "$WORKDIR/run/velarx" ps -a --format '{{.Names}}' | grep -c '^agent-')
    check "of the two only the last can still be there" yes "$([ "$left" -lt 2 ] && echo yes || echo "$left")"
}

@test "a killed run leaves no sandbox and no trap" {
    local w p first; w=$(workspace); p=$(policy "$w")
    "${AGENT[@]}" "$p" -- sh -c 'u=$VELARX_AGENT_URL/api/issue; curl -s $u/8; cp /bin/true su; chmod 6755 su; curl -s $u/here; sleep 600' > "$WORKDIR/first.log" 2>&1 3>&- &
    first=$!
    timeout 60 cat "$WORKDIR/here" > /dev/null || e2e_die "the first run does not start: $(cat "$WORKDIR/first.log")"
    # (the process of `env` became velarx-agent)
    kill -KILL "$first"
    # (a run waits until the one before it in its workspace is removed)
    agent "$p" true
    check "the next run starts" 0 "$status"
    check "the setuid bit is gone" 755 "$(stat -c %a "$w/su")"
    check "its calls are kept" 1 "$(cat "$WORKDIR"/state/velarx-agent/*.calls | grep -c '"/api/issue/8"')"
}

@test "a sandbox whose engine is killed has no receipt and leaves no trap" {
    local w p first; w=$(workspace); p=$(policy "$w")
    "${AGENT[@]}" "$p" -- sh -c 'cp /bin/true su; chmod 6755 su; curl -s $VELARX_AGENT_URL/api/issue/here; sleep 600' > "$WORKDIR/first.log" 2>&1 3>&- &
    first=$!
    timeout 60 cat "$WORKDIR/here" > /dev/null || e2e_die "the run does not start: $(cat "$WORKDIR/first.log")"
    pkill -KILL -P "$first" || e2e_die "no engine to kill"
    wait "$first"
    check "it fails" 125 "$?"
    check "with no receipt" 0 "$(grep -c "velarx-agent: receipt" "$WORKDIR/first.log")"
    # (a run waits until the one before it in its workspace is removed)
    agent "$p" true
    check "the next run starts" 0 "$status"
    check "the setuid bit is gone" 755 "$(stat -c %a "$w/su")"
}

@test "an image that is not verified, or named by a tag, needs a word in the policy" {
    local p; p=$(policy "$(workspace)")
    sed -i '/^allow_unverified/d' "$p"
    agent "$p" echo RAN
    check "not verified: does not run" 0 "$(grep -cx RAN <<< "$output")"
    sed -i '/^allow_tag/d' "$p"
    agent "$p" echo RAN
    check_match "a tag: refused" "not named by its digest" "$output"
}

@test "the same in gVisor" {
    command -v runsc > /dev/null || skip "no runsc"
    local p; p=$(policy "$(workspace)"); sed -i "s#^wall.*#wall = \"gvisor\"\nrunsc = \"$(command -v runsc)\"#" "$p"
    agent "$p" sh -c 'cat /proc/sys/kernel/osrelease; curl -s $VELARX_AGENT_URL/api/issue/7; curl -s $VELARX_AGENT_URL/api/other; echo x > added; echo x > /tmp/made'
    check "the kernel is not the host's" 0 "$(grep -cxF "$(uname -r)" <<< "$output")"
    check_match "the call is answered" "done" "$output"
    check_match "the other is refused" "not approved" "$output"
    check "the change is in the receipt" True "$(receipt '"/added" in r["workspace"]')"
    check "what is in memory is said not to be" True "$(receipt 'r["files"]["/tmp"].startswith("NOT RECORDED")')"
    check "and the receipt says that it was gVisor" True "$(receipt '"runsc" in r["runtime"]')"
}
