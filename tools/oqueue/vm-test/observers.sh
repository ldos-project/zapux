#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# Real native callback and BPF attach/delivery tests. Requires SAMPLE_OQUEUE=m
# and tools/oqueue/bpf built; run via run.sh KERNEL_TREE observers.sh.
/bin/busybox --install -s /bin
mount -t proc none /proc || exit 1
mount -t sysfs none /sys || exit 1
mount -t devtmpfs none /dev || exit 1
OQ=/sys/kernel/oqueue
mount -t oqueue none "$OQ" || exit 1
mount -t bpf none /sys/fs/bpf || exit 1

fail() {
	echo "OQUEUE_OBSERVERS_VM_FAIL: $*"
	dmesg
	poweroff -f
	exit 1
}
check() {
	if eval "$1"; then
		echo "ok: $2"
	else
		fail "$2"
	fi
}
value() {
	sed -n "s/.*: $1=//p" /tmp/bpf-observers.out | tail -1
}
unload_sample() {
	# BPF struct_ops/BTF references can be released after an RCU grace period.
	for attempt in $(seq 50); do
		rmmod oqueue_sample 2>/dev/null && return 0
		sleep 0.1
	done
	return 1
}

[ -s /oqueue_observe_modes.ko ] || fail missing-native-module
[ -s /oqueue_sample.ko ] || fail missing-sample-module
[ -x /bin/oqbpf ] || fail missing-oqbpf
for object in observe_deferred bad_observer_inline_sleepable bad_observer_mode \
	bad_observer_shape bad_observer_mismatch bad_observer_sleepable_member; do
	[ -s "/$object.bpf.o" ] || fail "missing-$object"
done

# Built-in module parameter names follow their compilation unit. Discover the
# real knob instead of assuming a module name, and force a small bounded ring.
RING_PARAM=
for parameter in /sys/module/*/parameters/strong_ring_len; do
	[ -f "$parameter" ] || continue
	[ -z "$RING_PARAM" ] || fail ambiguous-strong-ring-parameter
	RING_PARAM=$parameter
done
[ -n "$RING_PARAM" ] || fail missing-strong-ring-parameter
OLD_RING=$(cat "$RING_PARAM")
echo 8 > "$RING_PARAM" || fail setting-strong-ring-capacity
check '[ "$(cat "$RING_PARAM")" = 8 ]' 'bounded test ring configured'
dmesg -c > /tmp/boot-dmesg

# Init performs real scalar publications, blocked/sleeping callbacks, pressure
# revocation, drain, repeated attach/detach, and queue destruction while attached.
# Reload after clean unload also catches stale callbacks into module text.
for run in 1 2; do
	echo "=== native observer regression $run ==="
	timeout 30 insmod /oqueue_observe_modes.ko ring_records=8 || fail "native-load-$run"
	dmesg > /tmp/native-dmesg
	check "[ \$(grep -c 'OQUEUE_OBSERVERS_PASS assertions=.* failures=0' /tmp/native-dmesg) = $run ]" \
		"native assertions passed on run $run"
	for marker in INLINE_PASS DEFERRED_PASS PRESSURE_PASS REATTACH_PASS DESTROY_PASS; do
		check "[ \$(grep -c \"oqueue_observe_modes: $marker\" /tmp/native-dmesg) = $run ]" \
			"$marker run $run"
	done
	check "grep -q 'PRESSURE_PASS queued=[0-9]* delivered=[0-9]* revoked=1' /tmp/native-dmesg" \
		'pressure actually revoked the observer'
	timeout 30 rmmod oqueue_observe_modes || fail "native-unload-$run"
	sleep 0.1
	check '[ ! -d /sys/module/oqueue_observe_modes ]' 'native module fully unloaded'
	check "[ \$(dmesg | grep -c OQUEUE_OBSERVERS_UNLOADED) = $run ]" \
		"explicit native unload marker $run"
	check '[ ! -e "$OQ/samples/oqueue/observe_modes" ] &&
	       [ ! -e "$OQ/samples/oqueue/observe_modes_lifetime" ]' \
		'native synthetic queues removed'
done
echo "$OLD_RING" > "$RING_PARAM" || fail restoring-strong-ring-capacity

# The ordinary deferred BPF member and the sleepable member receive the same
# real ticks. The latter executes bpf_copy_from_user(NULL), requiring EFAULT.
echo '=== deferred and sleepable BPF observers ==='
insmod /oqueue_sample.ko period_ms=20 || fail sample-load
timeout 20 oqbpf -t 2 /observe_deferred.bpf.o > /tmp/bpf-observers.out 2>&1 || {
	cat /tmp/bpf-observers.out
	fail positive-bpf-observer
}
cat /tmp/bpf-observers.out
check '[ "$(value ordinary_calls)" -gt 0 ]' 'ordinary deferred BPF callback delivered'
check '[ "$(value sleepable_calls)" -gt 0 ]' 'sleepable BPF callback delivered'
for counter in ordinary_entries ordinary_exits sleepable_entries sleepable_exits; do
	check "[ \"\$(value $counter)\" -gt 0 ]" "$counter delivered"
done
check '[ "$(value sleepable_copy_faults)" = "$(value sleepable_calls)" ] &&
       [ "$(value sleepable_copy_success)" = 0 ]' 'sleepable helper executed on every delivery'
for counter in ordinary_bad_size ordinary_bad_order sleepable_bad_size sleepable_bad_order; do
	check "[ \"\$(value $counter)\" = 0 ]" "$counter"
done
dmesg > /tmp/observer-dmesg
# Require all six stable detach summaries, and compare the actual counters
# rather than assuming a successful attach implies loss-free delivery.
check 'awk '\''/oqueue: observer path=(samples[.]oqueue[.]ticks|fn[.]oqueue_sample_work[.](entry|exit)) mode=deferred / {
	n++; q=-1; d=-1; r=-1;
	for (i=1; i<=NF; i++) {
		split($i, a, "=");
		if (a[1]=="path") paths[a[2]]++;
		if (a[1]=="queued") q=a[2]+0;
		if (a[1]=="delivered") d=a[2]+0;
		if (a[1]=="revoked") r=a[2]+0;
	}
	if (q<=0 || q!=d || (r!=0 && r!=1)) bad=1;
	print;
} END { exit !(n==6 && paths["samples.oqueue.ticks"]==2 &&
	paths["fn.oqueue_sample_work.entry"]==2 &&
	paths["fn.oqueue_sample_work.exit"]==2 && !bad) }'\'' /tmp/observer-dmesg' \
	'BPF detach counters prove accepted records were drained'

# Load real struct_ops objects, not source/wiring assertions. Every malformed
# mode/member combination must be rejected by the verifier or attach path.
echo '=== reject incompatible BPF observer members ==='
for object in bad_observer_inline_sleepable bad_observer_mode bad_observer_shape \
	bad_observer_mismatch bad_observer_sleepable_member; do
	if timeout 20 oqbpf -t 0 "/$object.bpf.o" > "/tmp/$object.out" 2>&1; then
		cat "/tmp/$object.out"
		fail "$object-accepted"
	else
		status=$?
		cat "/tmp/$object.out"
		# oqbpf returns 1 for load/attach rejection; signals/timeouts fail.
		[ "$status" = 1 ] || fail "$object-unexpected-exit-$status"
		echo "ok: $object rejected"
	fi
done
unload_sample || fail sample-unload
check '[ ! -d /sys/module/oqueue_sample ]' 'BPF sample fixture fully unloaded'
sleep 0.1
dmesg > /tmp/final-dmesg
check '! grep -E "OQUEUE_OBSERVERS_FAIL|oqueue_observe_modes: FAIL:|BUG:|WARNING:|KASAN:|UBSAN:|Call Trace:|Out of memory:|scheduling while atomic|sleeping function called from invalid context" /tmp/final-dmesg' \
	'no regression failures, kernel warnings, memory errors or atomic sleeps'
cat /tmp/final-dmesg
echo OQUEUE_OBSERVERS_VM_PASS
poweroff -f
