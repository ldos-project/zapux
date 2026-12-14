#!/bin/sh
# SPDX-License-Identifier: GPL-2.0
#
# evolve.sh: the driver of an evolution-style experiment
# (Documentation/trace/oqueue-evolution.rst). A long-running workload keeps
# running while candidate policies are installed, measured and revoked
# underneath it, each against a fresh measurement of Linux's default:
#
#   for each round, for each candidate:
#     baseline window   no policy: Linux's default decides
#     install           oqbpf CAND.bpf.o; wait until the policy is active
#     candidate window  the candidate decides; the out-of-band guard below
#                       watches the workload's median latency
#     revoke            oqbpf asks the policy to detach (or a guard already
#                       revoked it); wait until the forced reset covers it,
#                       then let the workload settle
#     journal           one line: both windows' metrics and what happened
#
# The guards (evo_ra_guard.bpf.o, evo_slo_guard.bpf.o) are installed once,
# before the first candidate, and stay for the whole experiment.
#
# usage: evolve.sh [-w WINDOW_S] [-p PHASE_S] [-r ROUNDS] [-S SETTLE_S]
#                  [-s USER_SLO_US] [-o OBJDIR] [-j JOURNAL] [-l LOGDIR]
#                  DATA CANDIDATE...
#
#   DATA        a large file or block device for evo_workload to read
#   CANDIDATE   a BPF object of the policy "evo", without .bpf.o (evo_double)
#   -w          seconds per measurement window (default 20)
#   -p          seconds per workload phase (default WINDOW_S / 2, so that
#               every window sees both phases)
#   -r          rounds over the candidate list (default 1)
#   -S          seconds to wait after a revocation before the next baseline
#               window, while the workload's state recovers (default 2)
#   -s          the out-of-band guard's bound on the workload's median read
#               latency in microseconds; three intervals above it in a row
#               detach the policy (default 5000)
#   -o          where the .bpf.o files are (default this script's directory)
#   -j          the journal, appended to (default ./evolve.journal)
#   -l          keep the raw logs there: the workload's per-interval lines,
#               and oqbpf's output (each candidate's and the guards' final
#               global variables)
#
# Needs oqbpf and evo_workload on PATH or next to the objects, oqueuefs at
# $OQUEUE_FS (default /sys/kernel/oqueue), and root.
set -u
WIN=20 PHASE= ROUNDS=1 SETTLE=2 USER_SLO=5000 OBJ=$(dirname "$0")
JOURNAL=evolve.journal LOGDIR=
while getopts w:p:r:S:s:o:j:l: opt; do
	case $opt in
	w) WIN=$OPTARG ;;
	p) PHASE=$OPTARG ;;
	r) ROUNDS=$OPTARG ;;
	S) SETTLE=$OPTARG ;;
	s) USER_SLO=$OPTARG ;;
	o) OBJ=$OPTARG ;;
	j) JOURNAL=$OPTARG ;;
	l) LOGDIR=$OPTARG ;;
	*) sed -n '/^# usage:/,/^# Needs/s/^# \{0,1\}//p' "$0" >&2; exit 2 ;;
	esac
done
shift $((OPTIND - 1))
[ $# -ge 2 ] || { echo "usage: evolve.sh [options] DATA CANDIDATE..." >&2; exit 2; }
DATA=$1; shift
PHASE=${PHASE:-$((WIN / 2))}
[ "$PHASE" -ge 1 ] || PHASE=1
OQ=${OQUEUE_FS:-/sys/kernel/oqueue}
POL=evo
PATH=$OBJ:$PATH
[ -f "$OQ/policies" ] || { echo "evolve: no oqueuefs at $OQ" >&2; exit 1; }
W=$(mktemp -d)

log() { echo "evolve: $*"; }
now() { cut -d' ' -f1 /proc/uptime; }
# The state of the policy, and its reason after "#", from oqueuefs.
pstate() { sed -n "s/^$POL \([a-z]*\) .*/\1/p" "$OQ/policies" | head -1; }
preason() { sed -n "s/^$POL [a-z]* [^#]*# //p" "$OQ/policies" | head -1; }
# A field of ra_window's metadata.yaml (the replaceable's, not the OQueue's).
rameta() { sed -n "/^replaceable:/,\$s/^$1: //p" "$OQ/fn/oqueue_replaceable_ra_window/exit/metadata.yaml"; }
rsf() { sed -n "s/^$1: //p" "$OQ/reset"; }

# Wait until the forced reset has covered every throw-out so far.
reset_wait() {
	req=$(rsf requests) i=0
	while [ "$(rsf covered)" -lt "$req" ] && [ $i -lt 100 ]; do
		sleep 0.1; i=$((i + 1))
	done
}

# measure SECS: run for SECS seconds and print the workload's metrics over
# them, "seq_mbps runs_mbps p50_us p99_us": the mean throughput of each
# phase's intervals, and the mean of the intervals' p50s and p99s. While a
# policy is active, the out-of-band guard detaches it once USER_SLO is
# broken three intervals in a row, and leaves $W/oob behind.
measure() {
	start=$(wc -l < "$W/workload.log") bad=0
	rm -f "$W/oob"
	end=$(($(date +%s) + $1))
	while [ "$(date +%s)" -lt "$end" ]; do
		sleep 1
		p50=$(tail -n 1 "$W/workload.log" | sed -n 's/.* p50_us=\([0-9]*\).*/\1/p')
		[ "$(pstate)" = active ] || continue
		if [ "${p50:-0}" -gt "$USER_SLO" ]; then
			bad=$((bad + 1))
		else
			bad=0
		fi
		if [ $bad -ge 3 ] && [ ! -f "$W/oob" ]; then
			log "out-of-band guard: p50 ${p50}us > ${USER_SLO}us, detaching $POL" >&2
			echo "detach $POL" > "$OQ/policies"
			: > "$W/oob"
		fi
	done
	tail -n +$((start + 1)) "$W/workload.log" | awk '
		/^evo / {
			for (i = 2; i <= NF; i++) { split($i, kv, "="); v[kv[1]] = kv[2] }
			if (v["phase"] == "seq") { s += v["mbps"]; ns++ }
			else { r += v["mbps"]; nr++ }
			p50 += v["p50_us"]; p99 += v["p99_us"]; n++
		}
		END {
			printf "%d %d %d %d\n", ns ? s / ns : 0, nr ? r / nr : 0,
				n ? p50 / n : 0, n ? p99 / n : 0
		}'
}

cleanup() {
	[ -n "${PPID_:-}" ] && kill "$PPID_" 2>/dev/null
	[ -n "${GPID:-}" ] && kill "$GPID" 2>/dev/null
	[ -n "${WPID:-}" ] && kill "$WPID" 2>/dev/null
	wait 2>/dev/null
	if [ -n "$LOGDIR" ]; then
		mkdir -p "$LOGDIR" && cp "$W"/*.log "$LOGDIR/"
	fi
	rm -rf "$W"
}
trap cleanup EXIT
trap 'exit 1' INT TERM

evo_workload -p "$PHASE" -m evo_app "$DATA" > "$W/workload.log" 2>&1 &
WPID=$!
oqbpf "$OBJ/evo_ra_guard.bpf.o" "$OBJ/evo_slo_guard.bpf.o" > "$W/guards.log" 2>&1 &
GPID=$!
i=0
while ! grep -q "^policy $POL bpf " "$OQ/guards" && [ $i -lt 50 ]; do
	sleep 0.1; i=$((i + 1))
done
grep -q "^policy $POL bpf " "$OQ/guards" || { cat "$W/guards.log"; log "guards did not attach"; exit 1; }
log "workload pid $WPID, guards:"
sed 's/^/evolve:   /' "$OQ/guards"
log "ra_window guards: $(sed -n 's/^  - {kind: [a-z_]*, fn: \("[^"]*"\).*/\1/p' "$OQ/fn/oqueue_replaceable_ra_window/exit/metadata.yaml")"
sleep "$SETTLE"

[ -s "$JOURNAL" ] || echo "# time round cand base_seq_mbps base_runs_mbps base_p50_us base_p99_us cand_seq_mbps cand_runs_mbps cand_p50_us cand_p99_us to_active_s state rejections revocations # reason" >> "$JOURNAL"
round=1
while [ $round -le "$ROUNDS" ]; do
	for cand in "$@"; do
		base=$(measure "$WIN")
		log "round $round $cand baseline:  seq_mbps runs_mbps p50_us p99_us = $base"

		rej0=$(rameta rejections) rev0=$(rameta revocations)
		t0=$(now)
		oqbpf "$OBJ/$cand.bpf.o" > "$W/$cand.log" 2>&1 &
		PPID_=$!
		# Warming up: until the policy proposes and the kernel commits,
		# or a guard or the commit throws it out.
		i=0
		while case $(pstate) in ''|warmup) true ;; *) false ;; esac &&
		      [ $i -lt 100 ]; do
			sleep 0.1; i=$((i + 1))
		done
		t1=$(now)
		state=$(pstate)
		took=$(echo "$t0 $t1" | awk '{ printf "%.1f", $2 - $1 }')
		log "round $round $cand: $state after $took s"
		if [ "$state" = active ]; then
			res=$(measure "$WIN")
			log "round $round $cand candidate: seq_mbps runs_mbps p50_us p99_us = $res"
		else
			res="0 0 0 0"
		fi
		# What happened to the policy, before its links go.
		state=$(pstate) reason=$(preason)
		[ -f "$W/oob" ] && [ "$state" != revoked ] && reason="out-of-band: p50 over ${USER_SLO}us"
		grep "^$POL " "$OQ/policies" | sed 's/^/evolve:   policies: /'
		kill "$PPID_"; wait "$PPID_"; PPID_=
		reset_wait
		log "round $round $cand: reset: $(rsf last | cut -d' ' -f2-8)"
		echo "$(date +%s) $round $cand $base $res $took ${state:-gone} $(($(rameta rejections) - rej0)) $(($(rameta revocations) - rev0)) # ${reason:-}" >> "$JOURNAL"
		sleep "$SETTLE"
	done
	round=$((round + 1))
done
log "guards at the end:"
sed 's/^/evolve:   /' "$OQ/guards"
