#!/usr/bin/env bash
# Concurrency width for test invocations that share one machine: one invocation per CPU, and no more than one per 1.5 GB of memory.
# Prints the width. Deliberate oversubscription is the caller's explicit multiple of this width, not this script's concern.
set -euo pipefail
if [ "$(uname -s)" = "Darwin" ]; then
  cpus=$(sysctl -n hw.ncpu)
  mem_bytes=$(sysctl -n hw.memsize)
else
  cpus=$(nproc)
  mem_bytes=$(( $(awk '/MemTotal/ {print $2}' /proc/meminfo) * 1024 ))
fi
by_mem=$(( mem_bytes / (1536 * 1024 * 1024) ))
width=$cpus
if [ "$by_mem" -lt "$width" ]; then width=$by_mem; fi
if [ "$width" -lt 1 ]; then width=1; fi
echo "$width"
