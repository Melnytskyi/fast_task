#!/bin/sh
# Fails when a scheduler-core header directly or transitively includes one from a higher layer.
#
# Layers, low to high:
#   0 base       hdi, thread_identity, allocators, debug_objects, futex_global,
#                dormant_broker, preemption, cpu_relax, event, notifier, io_platform
#   1 io         src/tasks/io/** (reactor interface, config, platform engines)
#   2 pool       storage types, the ops table, the executor registry, the queue storage
#   3 notify     the floating driver and the timer glue
#   4 runtime    the singletons, the pool manager, stop-the-world, pool_wake
#   5 execution  one task on one worker thread
#
# Note: src/tasks/io/linux/{worker_uring,linux_io_cancel}.hpp bridge into core
# execution/runtime headers (bidirectional at the .hpp level for zero-overhead
# inline waits), so tasks/io/ is checked for self-consistency without pulling
# higher-layer core headers unless explicitly listed as bridge headers.

set -u

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root" || exit 1

awk '
function is_io_bridge(p) {
    return (p == "tasks/io/linux/linux_io_cancel.hpp" ||
            p == "tasks/io/win/win_io_cancel.hpp")
}

function layer_of(p) {
    if (p == "tasks/core/runtime/hdi.hpp" ||
        p == "tasks/core/runtime/thread_identity.hpp" ||
        p == "tasks/core/runtime/allocators.hpp" ||
        p == "tasks/core/runtime/debug_objects.hpp" ||
        p == "tasks/core/runtime/futex_global.hpp" ||
        p == "tasks/core/runtime/wait_word.hpp" ||
        p == "tasks/core/pool/dormant_broker.hpp" ||
        p == "tasks/core/execution/preemption.hpp" ||
        p == "tasks/util/cpu_relax.hpp" ||
        p == "tasks/core/notify/event.hpp" ||
        p == "tasks/core/notify/notifier.hpp" ||
        p == "tasks/io/io_platform.hpp" ||
        p == "tasks/io/worker_io.hpp")
        return 0
    if (p == "tasks/core/notify/pool_wake.hpp")
        return 4
    if (p ~ /^tasks\/io\//)
        return is_io_bridge(p) ? -1 : 1
    if (p ~ /^tasks\/core\/pool\//)
        return 2
    if (p ~ /^tasks\/core\/notify\//)
        return 3
    if (p ~ /^tasks\/core\/runtime\//)
        return 4
    if (p ~ /^tasks\/core\/execution\//)
        return 5
    return -1
}

function dfs(root_f, root_layer, cur,    i, nxt, key, nxt_layer) {
    for (i = 1; i <= deg[cur]; ++i) {
        nxt = adj[cur, i]
        key = root_f SUBSEP nxt
        if (key in visited)
            continue
        visited[key] = 1
        nxt_layer = layer_of(nxt)
        if (nxt_layer > root_layer) {
            if (cur == root_f) {
                printf "src/%s (layer %d) includes %s (layer %d)\n", root_f, root_layer, nxt, nxt_layer > "/dev/stderr"
            } else {
                printf "src/%s (layer %d) transitively includes %s (layer %d) via %s\n", root_f, root_layer, nxt, nxt_layer, cur > "/dev/stderr"
            }
            status = 1
        }
        dfs(root_f, root_layer, nxt)
    }
}

BEGIN {
    status = 0
}

FNR == 1 {
    cur_file = FILENAME
    sub(/^src\//, "", cur_file)
    files[cur_file] = 1
}

/^[ \t]*#[ \t]*include[ \t]*<tasks\/[^>]*>/ {
    line = $0
    sub(/^[^<]*</, "", line)
    sub(/>.*$/, "", line)
    adj[cur_file, ++deg[cur_file]] = line
}

END {
    for (f in files) {
        own = layer_of(f)
        if (own < 0)
            continue
        dfs(f, own, f)
    }
    if (status == 0) {
        print "check_layers: direct and transitive include direction is clean"
    }
    exit status
}
' $(find src/tasks -type f -name '*.hpp' | sort) || exit 1

# Public-header isolation gate: installed headers must never include internal src/tasks/* headers (G-20).
if grep -rnE '^[[:space:]]*#[[:space:]]*include[[:space:]]*[<"](tasks/|src/)' include/; then
    echo "check_layers: public header includes internal tasks/ or src/ header" >&2
    exit 1
fi
echo "check_layers: public-header isolation is clean"
