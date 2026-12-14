#!/bin/busybox sh
# SPDX-License-Identifier: GPL-2.0
# OQueues from modules: oqueue_create() in a module, a strongly observable
# module function, module functions under fn/, unloading while observed,
# and a replaceable function and a defined OQueue defined in a module.
# Needs CONFIG_SAMPLE_OQUEUE=m. Run via run.sh.
/bin/busybox --install -s /bin
mount -t proc none /proc; mount -t sysfs none /sys; mount -t devtmpfs none /dev
OQ=/sys/kernel/oqueue; mount -t oqueue none $OQ
step() { echo; echo "=== $* ==="; }
F=$OQ/fn/oqueue_sample_work

step "before insmod"; ls $OQ; ls $F 2>&1
step insmod; insmod /oqueue_sample.ko && ls $OQ
step "strong_functions"; cat $OQ/strong_functions
step "static OQueue"; ls $OQ/samples/oqueue/ticks; cat $OQ/samples/oqueue/ticks/metadata.yaml
echo "weak (history kept since creation):"; oqcat -r 2 $OQ/samples/oqueue/ticks/weak_observe
echo "strong:"; oqcat -n 2 $OQ/samples/oqueue/ticks/strong_observe
step "module function"; ls $OQ/fn | grep -x oqueue_sample_work; ls $F/entry
sed -n '/strong_observable/p;/instances/,/^fprobe_registered/p' $F/entry/metadata.yaml
oqcat -n 2 $F/entry/strong_observe; oqcat -n 2 $F/exit/strong_observe
step "static site (producer: static)"
S=$OQ/fn/oqueue_sample_static_work/entry
grep '^producer' $S/metadata.yaml; oqcat -n 2 $S/strong_observe

step "rmmod while observed"
oqcat $OQ/samples/oqueue/ticks/strong_observe > /tmp/ticks & T=$!
oqcat $F/exit/strong_observe > /tmp/exits & E=$!
sleep 1; rmmod oqueue_sample; echo "rmmod: $?"; sleep 1
echo "ticks reader exited (EOF on destroy): $(kill -0 $T 2>/dev/null && echo no || echo yes), read $(wc -l < /tmp/ticks)"
echo "exit reader read $(wc -l < /tmp/exits)"; kill $E 2>/dev/null; wait
ls $OQ; ls $F 2>&1; grep -c oqueue_sample $OQ/strong_functions
step "reload"; insmod /oqueue_sample.ko period_ms=5
grep oqueue_sample $OQ/strong_functions; oqcat -n 1 $F/entry/strong_observe
grep -e fprobe_registered -e instances $F/entry/metadata.yaml
rmmod oqueue_sample

step "replaceable defined in a module"
C=$OQ/fn/oqueue_replaceable_sample_period
insmod /oqueue_sample.ko; grep sample_period $OQ/replaceables
grep -e '^producer' -e '^replaceable' $C/exit/metadata.yaml
oqcat -n 1 $C/exit/strong_observe
oqcat -n 1 $OQ/fn/oqueue_tp_sample_tick/entry/strong_observe
insmod /oqueue_passthrough.ko names=sample_period; grep sample_period $OQ/replaceables
rmmod oqueue_sample 2>/dev/null; echo "rmmod while replaced by another module: $?"
oqcat -n 1 $C/exit/strong_observe
rmmod oqueue_passthrough; rmmod oqueue_sample; echo "rmmod after: $?"
echo "listed after rmmod: $(grep -c sample_period $OQ/replaceables)"

step "module reloaded while its replaceable is observed"
insmod /oqueue_sample.ko period_ms=2000
oqcat -n 2 $C/exit/strong_observe > /tmp/p & sleep 0.5
rmmod oqueue_sample; insmod /oqueue_sample.ko period_ms=5
wait; cat /tmp/p
grep static_branch_enabled $C/exit/metadata.yaml
rmmod oqueue_sample
step "dmesg"; dmesg | grep -i -E "bug|warn|kasan|lockdep|oqueue|Call Trace" | head -20
echo OQUEUE_MODULES_DONE
poweroff -f
