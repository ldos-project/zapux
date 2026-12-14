#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# Arg-rewriters (<linux/oqueue_arg_rewrite.h>, Documentation/trace/oqueue.rst
# "Arg-rewriters"): every replaceable is listed in oqueuefs's arg_rewritables; a BPF
# arg-rewriter of ra_window runs and detaches; a guard rejects an arg-rewriter that
# makes the window larger, which is undone and revoked; the verifier
# refuses an arg-rewriter that writes a pointer argument; at most one
# arg-rewriter attaches to a function; a module's own arg-rewritable function, with an arg-rewriter that the
# guard revokes and one it lets through afterwards; an arg-rewriter that is a
# member of a policy, attached and detached with it, whose rejection by the
# guard revokes the whole policy; and a policy of an arg-rewriter that warms up
# over another's, proposes from an observer, and replaces it through the
# same switch and epoch as a replacement would.
# Needs CONFIG_SAMPLE_OQUEUE=m and tools/oqueue/bpf built. Run via run.sh.
/bin/busybox --install -s /bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
OQ=/sys/kernel/oqueue; mount -t oqueue none $OQ
mount -t bpf none /sys/fs/bpf
mount -t debugfs none /sys/kernel/debug
M=$OQ/fn/oqueue_replaceable_ra_window/exit/metadata.yaml
step() { echo; echo "=== $* ==="; }
FAILS=0
check() { if eval "$1"; then echo "ok: $2"; else echo "FAIL: $2"; FAILS=$((FAILS + 1)); fi; }
var() { sed -n "s/.*: $1=//p" /tmp/out | tail -1; }
reads() {
	for i in 1 2 3 4 5 6; do
		echo 3 > /proc/sys/vm/drop_caches
		dd if=/dev/vda of=/dev/null bs=4k count=2048 2>/dev/null
		sleep 0.3
	done
}

step "every replaceable is arg-rewritable"
cat $OQ/arg_rewritables | head -5
check "grep -q '^ra_window -\$' $OQ/arg_rewritables" "ra_window listed, no arg-rewriter"
check "grep -q '^arg_rewriter: null\$' $M && grep -q '^arg_rewriter_guards: \[\]\$' $M" \
	"its metadata reports none"
# No arg-rewritable function that is not a replaceable is tagged insert/directed.
check "grep -q 'errors=0' /sys/kernel/debug/zapos/check" \
	"the boot-time ZAPOS check passes"

step "an arg-rewriter"
oqbpf -t 4 /rw_half.bpf.o > /tmp/out 2>&1 &
sleep 0.5
grep -E '^(arg_rewriter|arg_rewriter_guard):' $M
check "! grep -q '^ra_window -\$' $OQ/arg_rewritables" "attached"
reads
wait; cat /tmp/out
check '[ "$(var rw_calls)" -gt 0 ]' "ra_window's arguments were rewritten"
check "grep -q '^ra_window -\$' $OQ/arg_rewritables" "detached"
check "grep -q '^arg_rewriter_guard_refused: 0\$' $M" "no guard, no rejection"
check '! oqbpf -t 1 /rw_half.bpf.o /rw_double.bpf.o > /tmp/out 2>&1' \
	"a second arg-rewriter of ra_window is refused"
check "grep -q '^ra_window -\$' $OQ/arg_rewritables" "none stayed attached"

step "a guard refuses a larger window"
oqbpf -t 4 /arg_rewriter_guard_ra.bpf.o /rw_double.bpf.o > /tmp/out 2>&1 &
sleep 0.5
grep -E '^(arg_rewriter|arg_rewriter_guard):' $M
reads
wait; cat /tmp/out
check '[ "$(var rw_calls)" -gt 0 ]' "the arg-rewriter ran"
check '[ "$(var rejected)" -gt 0 ]' "the guard rejected its result"
check "grep -q '^arg_rewriter_guard_refused: [1-9]' $M" "counted"
check "grep -q '^arg_rewriters_revoked: [1-9]' $M" "revoked"
check "dmesg | grep -q 'revoked: the guard of ra_window rejected'" "logged"
check "grep -q '^ra_window -\$' $OQ/arg_rewritables" "detached"

step "only integer arguments are writable"
check '! oqbpf -t 0 /bad_rw0.bpf.o > /tmp/out 2>&1' \
	"an arg-rewriter writing a pointer is refused"
grep -m2 -iE "no write support|only an integer|not allowed|-EACCES" /tmp/out

step "an arg-rewriter that belongs to a policy"
oqbpf -t 4 /polrw.bpf.o > /tmp/out 2>&1 &
sleep 0.5
grep '^polrw ' $OQ/policies
check "grep -q '^polrw active rw:ra_window\$' $OQ/policies" \
	"the policy is active, with its arg-rewriter"
check "! grep -q '^ra_window -\$' $OQ/arg_rewritables" "the arg-rewriter is attached"
reads
wait; cat /tmp/out
check '[ "$(var rw_calls)" -gt 0 ]' "ra_window's arguments were rewritten"
check "grep -q '^ra_window -\$' $OQ/arg_rewritables" "detached with the policy"

step "a guard's rejection revokes the policy"
oqbpf -t 4 /arg_rewriter_guard_ra.bpf.o /polrw_bad.bpf.o > /tmp/out 2>&1 &
sleep 0.5
reads
grep '^polrw ' $OQ/policies
check "grep -q '^polrw revoked rw:ra_window ' $OQ/policies" \
	"the policy is revoked, not only its arg-rewriter"
check "dmesg | grep -q 'policy polrw revoked: guard of the arg-rewriters of ra_window'" \
	"logged"
check "grep -q '^ra_window -\$' $OQ/arg_rewritables" "the arg-rewriter is detached"
wait

step "a policy's arg-rewriter warms up over another's, then takes over"
# polrw's arg-rewriter halves the window; polwarm warms up, its observer sees
# the calls, then proposes, and the kernel commits: its own arg-rewriter
# (quarter) applies from then on.
readers() {
	for r in 1 2 3; do
		(end=$(($(date +%s) + 3))
		 while [ $(date +%s) -lt $end ]; do
			dd if=/dev/vda of=/dev/null bs=4k skip=$((r * 4000)) count=3000 2>/dev/null
			echo 1 > /proc/sys/vm/drop_caches
		done) &
	done
	wait
}
oqbpf -s 0 -t 4 /polrw.bpf.o /polwarm.bpf.o > /tmp/out 2>&1 &
sleep 0.5
cat $OQ/policies
check "grep -q '^polwarm warmup rw:ra_window # from polrw\$' $OQ/policies" \
	"the policy warms up"
check "grep -q '^ra_window ' $OQ/arg_rewritables && ! grep -q '^ra_window -\$' $OQ/arg_rewritables" \
	"polrw's arg-rewriter is still the one attached"
(readers)
cat $OQ/policies
check "grep -q '^polwarm active rw:ra_window\$' $OQ/policies" \
	"polwarm is active after the commit"
check "grep -q '^polrw ' $OQ/policies && ! grep -q '^polrw active' $OQ/policies" \
	"polrw is not"
wait; cat /tmp/out
check '[ "$(var heard)" -ge 100 ]' "the observer saw the calls"
check '[ "$(var proposed_ok)" -ge 1 ] && [ "$(var propose_errs)" = 0 ]' "proposed"
check '[ "$(var pw_rw_calls)" -gt 0 ]' "its own arg-rewriter ran after the commit"
check "dmesg | grep -q 'policy polwarm committed' &&
       dmesg | grep -q 'policy polwarm replaces polrw'" "committed, replacing polrw"
check "grep -q '^ra_window -\$' $OQ/arg_rewritables" "detached"

step "a module's arg-rewritable function"
insmod /oqueue_arg_rewriter.ko
sleep 1
grep demo_window $OQ/arg_rewritables
dmesg | grep -E 'oqueue_arg_rewriter|demo_window' | tail -6
check "dmesg | grep -q 'oqueue_arg_rewriter: a second arg-rewriter is refused (-16)'" \
	"a second arg-rewriter is refused while the first is attached"
check "dmesg | grep -q 'oqueue_arg_rewriter: demo_window(16, 64) = 16'" \
	"the guard undid the arg-rewriter that zeroed the window"
check "dmesg | grep -q 'zero.*revoked: the guard of demo_window'" \
	"that arg-rewriter was revoked"
check "dmesg | grep -q 'halve attached after zero was revoked: demo_window(16, 64) = 8'" \
	"the next one attached and applies"
check "grep -q '^demo_window halve ' $OQ/arg_rewritables" "the other stays"
check "rmmod oqueue_arg_rewriter" "unloads"
check "! grep -q '^demo_window ' $OQ/arg_rewritables" "gone with the module"

step "dmesg"; dmesg | grep -iE "oqueue|bpf|BUG|WARN" | tail -20
echo; echo "FAILS=$FAILS"
poweroff -f
