#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# Guards of functions and guard coverage (Documentation/trace/oqueue.rst
# "Guards"): an exit guard of the void replaceable lru_candidates, which
# reads what the call wrote through its argument and revokes the policy
# "lru_junk" (lru_junk.bpf.c) once it wastes its proposals; two guards of
# one function, all of which must accept a call; a guard replaced by
# another through its link, with no call left unchecked; two decision
# guards of ra_window; oqueuefs's "guards" (every guard, and each policy's
# coverage) and metadata.yaml's "guards" and "last_refusal"; a guard of
# every policy ("*"); and oqueue.guards_required, which refuses an
# unguarded eBPF replacement and a policy no guard of its name or of "*"
# guards. Reclaim is forced by reading a scratch disk larger than memory.
# Needs tools/oqueue/bpf built. Run via run.sh.
/bin/busybox --install -s /bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
OQ=/sys/kernel/oqueue; mount -t oqueue none $OQ
mount -t bpf none /sys/fs/bpf
step() { echo; echo "=== $* ==="; }
FAILS=0
check() { if eval "$1"; then echo "ok: $2"; else echo "FAIL: $2"; FAILS=$((FAILS + 1)); fi; }
var() { sed -n "s/.*: $1=//p" "${2:-/tmp/out}" | tail -1; }
M=$OQ/fn/oqueue_replaceable_lru_candidates/exit/metadata.yaml
RA=$OQ/fn/oqueue_replaceable_ra_window/exit/metadata.yaml
reclaim() { dd if=/dev/vda of=/dev/null bs=1M 2>/dev/null; }
waitpol() {	# NAME PATTERN TENTHS
	i=0
	while ! grep -q "^$1$2" $OQ/policies && [ $i -lt $3 ]; do
		sleep 0.1; i=$((i + 1))
	done
}

step "no guards"
cat $OQ/guards
check "[ -z \"\$(cat $OQ/guards)\" ]" "guards is empty"
check "[ \"\$(cat $OQ/guards_required)\" = 0 ]" "guards_required is 0"
check "grep -q '^guards: \[\]\$' $M && grep -q '^last_refusal: null\$' $M" \
	"lru_candidates has no guard"

step "an unguarded policy's coverage"
oqbpf -t 3 /lru_junk.bpf.o > /tmp/out 2>&1 & P=$!
waitpol lru_junk ' active' 30
cat $OQ/guards
check "grep -q '^coverage lru_junk policy_guards=0 unguarded=lru_candidates\$' $OQ/guards" \
	"its replaceable has no guard"
wait $P

step "an exit guard revokes a policy for what the call wrote"
oqbpf -t 30 /exit_guard_any.bpf.o > /tmp/any 2>&1 & GA=$!
sleep 0.3
oqbpf -t 30 /exit_guard.bpf.o > /tmp/strict 2>&1 & GS=$!
sleep 0.3
cat $OQ/guards; sed -n '/^guards:/,/^rejections/p' $M
check "[ \$(grep -c '^exit lru_candidates bpf rejections=0 ' $OQ/guards) = 2 ]" \
	"two exit guards listed"
check "[ \$(grep -c '^  - {kind: exit, fn: \"bpf__oqueue_guard_lru_candidates_check\", owner: bpf, rejections: 0}\$' $M) = 2 ]" \
	"and in metadata.yaml"
oqbpf -t 10 /lru_junk.bpf.o > /tmp/out 2>&1 & P=$!
waitpol lru_junk ' active' 30
check "grep -q '^coverage lru_junk policy_guards=0 unguarded=-\$' $OQ/guards" \
	"its replaceable is guarded"
reclaim
waitpol lru_junk ' revoked' 50
cat $OQ/policies; cat $OQ/guards
check "grep -q '^lru_junk revoked .* # exit guard of lru_candidates rejected a call\$' $OQ/policies" \
	"lru_junk revoked by the exit guard"
check "dmesg | grep -q 'policy lru_junk revoked: exit guard of lru_candidates rejected a call'" \
	"logged"
check "grep -q '^exit lru_candidates bpf rejections=0 ' $OQ/guards &&
       grep -q '^exit lru_candidates bpf rejections=[1-9]' $OQ/guards" \
	"the second guard rejected, the first did not"
check "grep -q '^rejections: [1-9]' $M && grep -q '^revocations: [1-9]' $M" \
	"counted in metadata.yaml"
check "grep -q '^lru_candidates -\$' $OQ/replaceables" "its replacement detached"
kill $P $GA $GS; wait
cat /tmp/any /tmp/strict /tmp/out | grep -v libbpf
check '[ "$(var checked /tmp/any)" -gt 0 ] && [ "$(var rejected /tmp/any)" = 0 ]' \
	"the first guard checked and accepted"
check '[ "$(var checked /tmp/strict)" -gt 0 ] && [ "$(var rejected /tmp/strict)" -gt 0 ]' \
	"the second checked and rejected"
check "[ -z \"\$(cat $OQ/guards)\" ]" "the guards went with their maps"

step "a guard replaced by another, with no call unchecked"
oqbpf -s 6 -t 30 /exit_guard_any.bpf.o /exit_guard.bpf.o > /tmp/swap 2>&1 & G=$!
sleep 0.3
oqbpf -t 30 /lru_junk.bpf.o > /tmp/out 2>&1 & P=$!
waitpol lru_junk ' active' 30
reclaim
check "grep -q '^lru_junk active ' $OQ/policies" "the accepting guard lets it run"
i=0; while ! dmesg | grep -q 'as a guard of lru_candidates' && [ $i -lt 100 ]; do
	sleep 0.1; i=$((i + 1))
done
dmesg | grep 'as a guard of lru_candidates'
check "[ \$(grep -c '^exit lru_candidates ' $OQ/guards) = 1 ]" \
	"one guard throughout"
reclaim
waitpol lru_junk ' revoked' 50
check "grep -q '^lru_junk revoked .* # exit guard of lru_candidates rejected' $OQ/policies" \
	"the new guard revokes it"
kill $P $G; wait

step "two decision guards of ra_window"
oqbpf -t 30 /guard.bpf.o > /tmp/g1 2>&1 & G1=$!
oqbpf -t 30 /guard.bpf.o > /tmp/g2 2>&1 & G2=$!
sleep 0.5
check "[ \$(grep -c '^  - {kind: decision, ' $RA) = 2 ]" "both attached"
check "[ \$(grep -c '^decision ra_window bpf rejections=0 ' $OQ/guards) = 2 ]" \
	"both listed"
kill $G1 $G2; wait

step "guards_required: an unguarded eBPF replacement is refused"
echo 1 > $OQ/guards_required
check "[ \"\$(cat $OQ/guards_required)\" = 1 ] &&
       [ \"\$(cat /sys/module/oqueue/parameters/guards_required)\" = Y ]" \
	"switched on"
check '! oqbpf -t 0 /ra_double.bpf.o > /tmp/out 2>&1' "ra_double refused"
check "grep -q '^last_refusal: \"it has no guard (guards_required)\"\$' $RA" \
	"metadata.yaml says why"
check "dmesg | grep -q 'refused a replacement of ra_window: it has no guard'" "logged"

step "guards_required: a policy no guard of its name or of * guards is refused"
oqbpf -t 60 /exit_guard_any.bpf.o > /tmp/any 2>&1 & GA=$!
sleep 0.3
check '! oqbpf -t 0 /lru_junk.bpf.o > /tmp/out 2>&1' "lru_junk refused"
dmesg | grep 'policy lru_junk refused' | tail -1
check "dmesg | grep -q 'policy lru_junk refused: no guard of its name or of \"\\*\"'" \
	"logged why"

step "a guard of every policy covers it, and revokes it"
oqbpf -t 3 /pguard_any.bpf.o > /tmp/pany 2>&1 & GW=$!
sleep 0.2
oqbpf -t 10 /lru_junk.bpf.o > /tmp/out 2>&1 & P=$!
waitpol lru_junk ' active' 30
cat $OQ/guards
check "grep -q '^policy \\* bpf observers=0 timers=1 ' $OQ/guards" "the guard of *"
check "grep -q '^coverage lru_junk policy_guards=1 unguarded=-\$' $OQ/guards" \
	"lru_junk covered"
check "grep -q '^lru_junk active ' $OQ/policies" "so it activates"
waitpol lru_junk ' revoked' 30
check "grep -q '^lru_junk revoked .* # guard: third tick\$' $OQ/policies" \
	"the guard of * revoked it"
kill $P; wait $P $GW
check '[ "$(var revokes /tmp/pany)" = 1 ]' "one revocation"
kill $GA; wait $GA
echo 0 > $OQ/guards_required
check 'oqbpf -t 0 /ra_double.bpf.o > /tmp/out 2>&1' "switched off: ra_double attaches"

step "dmesg"; dmesg | grep -iE "oqueue|bpf|BUG|WARN" | tail -30
echo; echo "FAILS=$FAILS"
poweroff -f
