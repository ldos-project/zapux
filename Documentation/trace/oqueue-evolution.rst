.. SPDX-License-Identifier: GPL-2.0

====================================================
Evolving policies under a long-running workload
====================================================

This tutorial shows how to run an *evolution-style* experiment on zapux:
a workload keeps running for hours or days while policies are generated,
installed, measured, replaced and revoked underneath it, usually by a
script or an agent searching for a better policy. It assumes the concepts
of Documentation/trace/oqueue.rst (OQueues, replaceable functions,
policies, guards, ZAPOS tags) and shows how to put them together safely.
A complete, runnable example is in ``tools/oqueue/evolution/``; the sample
output below is from running it in the VM harness.

When this setup applies
=======================

Use it when the decision you want to improve is made by the kernel on the
workload's behalf (how much to read ahead, which page to evict, which task
to run), the workload cannot be restarted at will (a database, a
long-lived service, a training job), and you want to try many candidate
policies against the live workload instead of a benchmark. Each candidate
runs for a window of time and is then thrown out; a bad one must cost a
few seconds of degraded service, not the workload.

The loop is::

  observe -> hypothesize -> write a policy -> check it -> install (WARMUP)
     ^                                                         |
     |                                                  commit (ACTIVE)
     |                                                         |
  revoke or replace  <-  journal  <-  measure against a fresh baseline

The moving parts:

- a kernel built with ``kernel/configs/oqueue.config`` and
  ``CONFIG_ZAPOS_REACH`` (the reachability table that decides which
  replaceables an eBPF policy may replace);
- oqueuefs, mounted at ``/sys/kernel/oqueue``: the list of replaceables,
  the policies' states, the guards, the forced reset's log, and every
  OQueue's ``metadata.yaml`` and observer files;
- ``tools/oqueue/oqcat`` to read OQueues from userspace, and
  ``tools/oqueue/bpf/oqbpf`` to load BPF policies, observers and guards;
- the BPF programs themselves, built against the kernel's ``vmlinux``;
- ``scripts/zapos/check.py``, which vets a policy before it is loaded;
- guards, installed once by whoever runs the experiment, which revoke a
  candidate that hurts the workload or breaks a bound;
- a driver (``evolve.sh`` in the example) that alternates baseline and
  candidate windows and keeps a journal.

Before the loop: the trust boundary
===================================

Decide who may add what before the first candidate is installed, because
it cannot be fixed afterwards (see "Trust boundary" in
Documentation/trace/oqueue.rst):

- **Untrusted, generated freely:** eBPF policies and observers. The
  verifier, the reachability rules and the guards bound them.
- **eBPF guards:** loaded like any BPF program, and they can only reject a
  call or revoke a policy. An agent may propose and load one; have a
  person review the guards that state the bounds of the experiment, and
  any guard whose revocations protect an important policy or workload.
- **Trusted, approved by a person:** raw kernel modules and their helper
  code (module guards among them), livepatches (including decision-split
  patches), kfuncs and trusted side actions, ZAPOS tags and rebuild
  functions, and entries of ``indirect.txt``, ``barriers.txt`` and
  ``order-allow.txt``. Nothing checks these at attach time; ``check.py``
  only reports what they add.
- **Guards come first.** Install the guards that state the bounds of the
  experiment (decision guards, guards watching the workload's health)
  before the first candidate and leave them in place for the whole run.
  With ``oqueue.guards_required=1`` (``echo 1 >
  /sys/kernel/oqueue/guards_required``) the kernel holds you to it: it
  refuses an eBPF candidate that replaces an unguarded replaceable, or
  that no guard of its name or of ``*`` guards. An eBPF guard lives as
  long as its link: keep its loader running for the whole run, or pin its
  links (``bpftool struct_ops register GUARD.bpf.o /sys/fs/bpf/DIR``).
- **During the run:** an agent may propose a new eBPF guard (check it with
  ``check.py`` and against the default policy first: a guard can only make
  the experiment stricter, but one that rejects the default's own
  decision revokes every candidate). A new C-side extension is drafted,
  ideally together with its guard, and waits for human approval; do not
  let the loop build or load native code on its own.
- **Who runs the loop:** everything here (oqueuefs, loading struct_ops
  maps, modules) needs root, and root can detach any policy or guard, turn
  the forced reset or ``guards_required`` off, or load BPF programs no
  check covers. The kernel does not protect a search against root: give an
  agent a privileged service that checks and loads what it submits rather
  than root itself ("Control plane" in Documentation/trace/oqueue.rst).

Building
========

Build the kernel in its own directory. The commands below are the ones
used for the sample output; ``.config`` is the tree's existing
configuration, to which ``oqueue.config`` is merged::

  mkdir -p /tmp/b && cp .config /tmp/b/.config
  make O=/tmp/b oqueue.config
  scripts/config --file /tmp/b/.config -e ZAPOS_REACH -e DEBUG_FS
  make O=/tmp/b olddefconfig
  make O=/tmp/b -j16

``CONFIG_ZAPOS_REACH`` needs GCC with ``-fcallgraph-info`` and defaults to
y; without it eBPF replacements attach only to replaceables of actions.
Then build the BPF loader and examples, and the example of this tutorial,
against that build::

  make -C tools/oqueue                       # oqcat
  make -C tools/oqueue/bpf KDIR=/tmp/b LIBBPF_SRC=$PWD/tools/lib/bpf
  make -C tools/oqueue/evolution KDIR=/tmp/b LIBBPF_SRC=$PWD/tools/lib/bpf

On the target, as root::

  mount -t oqueue none /sys/kernel/oqueue
  mount -t debugfs none /sys/kernel/debug    # for zapos/reach
  mount -t bpf none /sys/fs/bpf

``tools/oqueue/vm-test/run.sh KTREE TEST`` boots ``KTREE``'s
``arch/x86/boot/bzImage`` in QEMU with a busybox initramfs and copies
``KTREE/tools/oqueue/bpf/{oqbpf,*.bpf.o}`` and
``KTREE/tools/oqueue/evolution/{evo_workload,*.bpf.o}`` into it. With an
``O=`` build, copy those build products into the same places under the
``O=`` directory (or build in-tree and pass ``.``), then::

  tools/oqueue/vm-test/run.sh /tmp/b evolution.sh

Choosing what to observe
========================

A policy is only as good as what it knows. Before writing one, watch the
decision you want to change and the workload's response to it; while a
policy runs, observers feed its state. The observer kinds differ in cost,
context and what they may lose:

=====================  ====================================================
Inline strong          Every event, run inside the producer (possibly in
                       NMI, or with scheduler or futex locks held): no
                       sleeping, no locks, cheapest. For counters, EWMAs,
                       per-CPU or per-task tables.
Deferred strong        Every event, copied into a per-CPU ring
                       (``oqueue.strong_ring_len`` elements, 4096 by
                       default) and run later from a workqueue, in process
                       context; a callback may sleep (BPF: an
                       ``*_sleepable`` member and ``SEC("struct_ops.s/...")``).
                       Order is per CPU only, delivery up to a tick late.
                       A full ring *revokes the observer* rather than block
                       the producer.
Weak                   Lossy: reads the OQueue's recent history
                       (``oqueue.history_len``, 1024 by default), per CPU
                       or global, whenever the reader polls. Never blocks
                       a producer, but while one is attached each element
                       costs the producer a copy into the history (and, on
                       a function OQueue, the probe). BPF: a ``struct
                       oqueue_bpf_weak_observer`` map, read through its
                       handle from any program, often a thread of the
                       policy (``struct oqueue_bpf_thread``); a module's
                       policy or userspace too.
Userspace (oqueuefs)   ``strong_observe``, ``weak_observe``,
                       ``weak_observe_global`` and the ``_ts`` variants of
                       the weak ones, read as CBOR, or as JSON with
                       ``oqcat``. For exploring and for the driver.
=====================  ====================================================

Where the events come from:

- every ftrace-able function has ``fn/<symbol>/entry`` and
  ``fn/<symbol>/exit`` OQueues, weakly observable; strongly only if the
  function is marked ``OQUEUE_STRONG_OBSERVABLE()`` (``vfs_read``,
  ``vfs_write``, ``handle_mm_fault``, ``submit_bio``; see
  ``strong_functions`` in oqueuefs);
- every replaceable ``<name>`` has ``fn/oqueue_replaceable_<name>/entry``
  (its arguments) and ``.../exit`` (the decision, whoever made it), both
  strongly observable and produced at the call site behind a static branch
  (``producer: static`` in ``metadata.yaml``);
- defined OQueues (``OQUEUE_DEFINE()``/``OQUEUE_PRODUCE()``,
  ``<linux/oqueue_events.h>``: ``sched_switch``, ``block_rq_complete``,
  ``wb_dirty_ratelimit`` and others) give exactly the arguments their
  site chooses and are always strongly observable. The events table in
  oqueue.rst lists them.

Start from userspace. While the example's workload runs::

  # F=/sys/kernel/oqueue/fn/oqueue_replaceable_ra_window
  # oqcat -n 2 $F/exit/strong_observe
  {"ts":86771298898,"caller":18446744071584274087,"cpu":1,"pid":899,"ctx":"task","ret":32,"duration":886}
  {"ts":86771362565,"caller":18446744071584274087,"cpu":1,"pid":899,"ctx":"task","ret":32,"duration":137}
  # grep -E '^(name|strong_len|producer)' $F/entry/metadata.yaml
  name: fn.oqueue_replaceable_ra_window.entry
  strong_len: 4096
  producer: static
  # oqcat -f -n 2 $F/entry/weak_observe
  {"caller":18446744071584274254,"cpu":2,"pid":899,"ctx":"task","args":{"ractl":18446683600573643656,"req_count":4,"proposed":32,"max_pages":32,"async":true}}
  {"caller":18446744071584274254,"cpu":2,"pid":899,"ctx":"task","args":{"ractl":18446683600573643656,"req_count":4,"proposed":32,"max_pages":32,"async":true}}

A strong reader asks for timestamps, so exit elements carry ``ts`` and
``duration``; the weak reader did not (``weak_observe_ts`` would). ``oqcat
-r N`` starts a weak reader at the N most recent elements and ``-f`` waits
for more. A function OQueue keeps its weak history only while someone
weakly observes it, so a fresh ``-r`` on an unobserved function finds
nothing; use ``-f``, or keep one reader open.

Observers as members of a policy
--------------------------------

An observer map that names a policy (``.policy = "evo"``) is a *member* of
it: it is attached, all or none with the other members, when the policy
starts its WARMUP (or is activated), and detached when the policy is
deactivated, replaced or revoked. A policy that warms up therefore builds
its state from live events before it makes a single decision, and nothing
of it is left behind when it goes. A policy observer is ``struct
oqueue_bpf_observer`` in BPF, ``oqueue_policy_add_observer()`` and
``oqueue_policy_add_weak_observer()`` (polled with
``oqueue_policy_weak_observer_next()`` from the policy's own thread) in a
module. Weak observer and thread maps (``struct oqueue_bpf_weak_observer``,
``struct oqueue_bpf_thread``) that name the policy are members as well: a
BPF policy's thread, started with its WARMUP and stopped with it, can drain
a weak observer every few milliseconds, or wait for its elements, and
propose when its state is warm (oqueue.rst, "BPF weak observers and
threads"; ``tools/oqueue/bpf/weak_thread.bpf.c``).

The example's ``evo_adapt.bpf.c`` watches ``ra_window``'s entry OQueue to
learn whether readers are streaming (decisions made from the readahead
marker, ``async``), and proposes to take over once it has seen 64
decisions::

  extern int bpf_oqueue_propose_ready(const char *name__str) __ksym;

  SEC("struct_ops/adapt_seen")
  void BPF_PROG(adapt_seen, const struct oqueue_fn_entry *e)
  {
          u64 s = score;

          score = s - s / 8 + (e->args[4] ? SCORE_ALL / 8 : 0);
          if (__sync_fetch_and_add(&seen, 1) + 1 == WARM_CALLS)
                  bpf_oqueue_propose_ready("ra_window");
  }

  SEC(".struct_ops.link")
  struct oqueue_bpf_observer adapt_obs = {
          .entry = (void *)adapt_seen,
          .path = "fn.oqueue_replaceable_ra_window.entry",
          .mode = OQUEUE_OBSERVER_INLINE,
          .policy = "evo",
  };

Overhead and loss
-----------------

An inline observer costs the producer its callback on every event; keep it
to a few counter updates. A deferred observer costs the producer one copy
into its CPU's ring, but if its callbacks fall more than a ring behind it
is revoked and its later events are lost. Detect that:

- the OQueue's ``metadata.yaml`` reports ``revocations``, the strong
  observers it has revoked;
- a deferred BPF observer that is no member of a policy logs, when it is
  detached, ``oqueue: observer path=... mode=deferred queued=N
  delivered=N revoked=0|1``;
- a module checks ``oqueue_callback_revoked()``.

A *policy member* that is revoked this way stops silently while the policy
goes on deciding from stale state. A long experiment should watch the
``revocations`` count of every OQueue its policies observe and treat an
increase as a failed candidate (the driver can detach it). Raise
``oqueue.strong_ring_len`` (boot parameter, or
``/sys/module/oqueue/parameters/strong_ring_len`` for observers attached
afterwards; ``oqueue_set_strong_len()`` per OQueue) if a callback is slow
by nature. A weak reader can tell from the file position how many
elements it missed.

Choosing a decision point
=========================

``replaceables`` lists every replaceable function with its current
replacement, ``arg_rewritables`` the functions whose arguments may be
rewritten, and each replaceable's ``metadata.yaml`` its policy, guards and
counters::

  # cat /sys/kernel/oqueue/replaceables | head -3
  # grep -E '^(replaceable|replacement|policy|guards|  -|rejections|revocations|last_refusal)' \
        /sys/kernel/oqueue/fn/oqueue_replaceable_ra_window/exit/metadata.yaml

Not every replaceable may be replaced by eBPF. An eBPF replacement could
skip a write, so the kernel refuses one whose replaceable's default
reaches a *protected* ZAPOS set, or one whose order is part of its contents
(*SEMANTICORDER*), directly or through its callees, or an unresolved
indirect call (fail closed). An arg-rewriter, or a replaceable of actions'
action, may not reach a SEMANTICORDER set either (the order rule). Ask the
running kernel::

  # echo oqueue_replaceable_ra_window > /sys/kernel/debug/zapos/reach
  # cat /sys/kernel/debug/zapos/reach
  oqueue_replaceable_ra_window allowed
  sets:
  rewrite ra_window: allowed
  # echo oqueue_replaceable_folio_mark_accessed > /sys/kernel/debug/zapos/reach
  # head -c 60 /sys/kernel/debug/zapos/reach
  oqueue_replaceable_folio_mark_accessed protected indirect

or the build, before booting it: ``scripts/zapos/check.py --reach BUILD
POLICY.bpf.o`` gives each replacement's verdict (below), and
``scripts/zapos/check.py --reach BUILD --why-refused`` the counts over all
replaceables and the review queue of calls that only lack a review in
``scripts/zapos/indirect.txt``. Sample output, from a build of this tree
with the configuration of the "Catalog of replaceables" (the counts and
the queue depend on the tree and the configuration; run it on your build
rather than relying on these)::

  replaceables without the fail-closed rule: REFUSED 28, ALLOWED 165, ACTION 4
  replaceables with it: REFUSED 31, ALLOWED 162, ACTION 4
  refused only because of unreviewed indirect or static calls: 3
  replaceable obj_cgroup_may_zswap: 1 sites
      kernel/cgroup/rstat.c:528 in css_rstat_flush
  ...

The "Catalog of replaceables" of Documentation/trace/oqueue.rst lists every
replaceable with what it decides and its verdicts for one configuration.
For readahead, ``ra_window`` decides the window outright; its section
"Readahead: which replaceable" says when to use ``get_init_ra_size`` or
``get_next_ra_size`` instead.

When the decision you want is inside a function that writes protected
state:

- **Arg-rewriter.** If the decision is an argument (a window, a batch, a
  limit), rewrite the argument and let the function's own body make the
  writes: an arg-rewriter is refused only if the function reaches a set
  whose order is part of its contents (the order rule of "ZAPOS tags",
  ``check-reach.py -r NAME`` tells). Pair
  it with the arg-rewriter guard of the function (``tools/oqueue/bpf``:
  ``rw_half.bpf.c`` and ``arg_rewriter_guard_ra.bpf.c``).
- **Decision-split livepatch.** ``tools/oqueue/livepatch/decision-split/``
  holds livepatches that move a decision out of such a function into a new
  decision-only replaceable, leaving the writes in default code (the
  header of each patch names the new replaceable and why).
  ``tools/oqueue/livepatch/build.sh PATCH`` builds the livepatch and the
  matching kernel; with ``OQUEUE_CHECK_PATCH=1`` it also vets the new
  replaceable by the reachability rule (``check-patch.py --reach``), and
  ``check.py`` accepts the patch as input. Read "Livepatch requirements"
  in Documentation/trace/oqueue.rst first: the livepatch must be built in
  the exact tree the running kernel was built from (``build.sh`` builds
  that kernel too, so plan for it before the run starts), a build takes
  about 10 to 15 minutes, and the module is trusted native code that needs
  approval. Once loaded, the replaceable is listed, observable and
  replaceable like a built-in one; its struct_ops type is in the
  livepatch's BTF, so a BPF program declares it itself, as
  ``tools/oqueue/bpf/ra_max.bpf.c`` does for ``ractl_max_pages``
  (``tools/oqueue/livepatch/ra-max.patch``). The running kernel trusts a
  livepatch's replaceables and does not check eBPF replacements of them:
  ``check.py`` does, so run it. Annotate the sites you expect to need when
  the kernel is built; keep livepatches for the few a search turns up.

Guards
======

**Install guards before the first candidate and keep them for the whole
experiment.** A generated policy is untrusted by construction; the guards
are what enforce the bounds of the experiment (see "Before the loop"
above), and they are what turns a bad candidate into a short dip instead
of an outage. eBPF guards are loaded like any BPF program and can only
reject or revoke; an agent may propose new ones during the run, and the
ones that bound the experiment deserve a person's review. A guard written
as a module is native code and needs approval. A guard is installed
separately from any policy, and revoking a policy never removes its
guards.

There are four kinds, plus the driver itself.

(a) **Decision guards** (``struct oqueue_guard_<name>``): any number per
replaceable, all called after every decision of whatever replaces it, in
the same context. Returning false makes that call return the default's
value, counts a rejection and revokes the whole policy from a workqueue.
Use them for bounds that hold for *any* policy. A void replaceable
(``get_scan_count``, ``lru_candidates``) has *exit guards* of the same
type, without the decision: called once the replacement returned, with its
arguments, they check what it wrote and revoke the policy, but cannot undo
the call. Updating a guard's link with another guard map (``oqbpf -s``)
replaces it with no call left unchecked. The example's
``evo_ra_guard.bpf.c``::

  SEC("struct_ops/ra_bound")
  bool BPF_PROG(ra_bound, unsigned long decision,
                struct readahead_control *ractl, unsigned long req_count,
                unsigned long proposed, unsigned long max_pages, bool async)
  {
          unsigned long bound = proposed > max_pages ? proposed : max_pages;

          return decision >= 1 && decision <= bound;
  }

  SEC(".struct_ops.link")
  struct oqueue_guard_ra_window ra_bound_ops = {
          .check = (void *)ra_bound,
  };

(b) **Arg-rewriter guards** (``struct oqueue_arg_rewriter_guard_<name>``):
see the original and the rewritten arguments together; a rejection
restores the caller's arguments and revokes the arg-rewriter (and its
policy).

(c) **Guards of a policy name, driven by observers**
(``struct oqueue_bpf_guard`` with ``.path`` and an ``entry``/``exit``/
``elem`` program): they observe any strongly observable OQueue, keep
state in their maps, and call ``bpf_oqueue_revoke_policy(reason, NULL)``
on an aggregate condition: a runnable task waited too long (the
``samples/oqueue/oqueue_guard_watchdog.c`` module), a workload's latency
went over its SLO, errors went up. Only guard programs may call that
kfunc. The example's ``lat_guard`` observes ``vfs_read()``'s exit with
timestamps and adds up the workload's read times::

  extern int bpf_oqueue_revoke_policy(const char *reason__str,
                                      struct bpf_prog_aux *aux) __ksym;

  SEC("struct_ops/on_read_exit")
  void BPF_PROG(on_read_exit, const struct oqueue_fn_exit *e)
  {
          if (!is_workload())             /* bpf_get_current_comm() */
                  return;
          __sync_fetch_and_add(&reads, 1);
          __sync_fetch_and_add(&read_ns, e->duration);
  }

  SEC("struct_ops/lat_tick")
  void BPF_PROG(lat_tick)
  {
          u64 n = __sync_lock_test_and_set(&reads, 0);
          u64 ns = __sync_lock_test_and_set(&read_ns, 0);

          if (n >= MIN_READS && ns > n * SLO_MEAN_US * 1000ULL)
                  bpf_oqueue_revoke_policy(lat_reason, NULL);
  }

  SEC(".struct_ops.link")
  struct oqueue_bpf_guard lat_guard = {
          .policy = "evo",
          .exit = (void *)on_read_exit,
          .path = "fn.vfs_read.exit",
          .mode = OQUEUE_OBSERVER_INLINE | OQUEUE_OBSERVER_TIMESTAMPS,
          .tick = (void *)lat_tick,
          .period_ms = 1000,
  };

(d) **Periodic guards** (``.tick`` and ``.period_ms`` only; the tick may be
sleepable): poll a condition every period. The example's ``app_guard``
reads the ``evo_app`` array map, which the workload fills with its own
per-interval latencies (``evo_workload -m evo_app`` finds the map by name
through the ``bpf()`` syscall), and revokes after three bad intervals in a
row: the application's own view of its SLO, fed from userspace.

**The out-of-band guard** is the driver: it reads the workload's metrics
and writes ``detach evo`` to ``/sys/kernel/oqueue/policies``. It reacts in
seconds, not microseconds, but it sees everything the application sees
and needs no kernel code; keep it as a backstop with a looser bound.

Guard the *workload's health* (latency, throughput, errors), not only
kernel invariants: a candidate can respect every bound in every decision
and still be bad for the application (``evo_tiny`` below). A guard of a
policy name stays installed while policies of that name come and go and
replace each other, and revokes whichever one is active or warming up;
``guards`` in oqueuefs lists each with its revocation count and last
reason, and a ``coverage`` line per policy. It guards one name: give all
candidates the same name, install a guard per name, or install a guard of
``*``, which guards every policy. With ``oqueue.guards_required=1``, a
candidate that no guard of its name or of ``*`` guards is refused.

What revocation does: every function the policy replaced returns to its
default, its arg-rewriters and observers are removed, the kernel waits for
the calls still in its code, and then the forced reset restores the ZAPOS
sets the policy could have written (through the functions it replaced or
rewrote and the kfuncs its programs call): reconstructible sets are
rebuilt, caches purged, derived orders re-sorted. ``policies`` shows
``revoked # <reason>``, dmesg ``oqueue: policy evo revoked: <reason>``
and one ``oqueue: reset N (...)`` line, and ``/sys/kernel/oqueue/reset``
the last reset and the sets it recovered. Recovery does not undo
decisions that already took effect (the pages a policy chose to evict
stay evicted). The readahead replaceables of the example reach no ZAPOS
set (their defaults compute a number; the caller writes the readahead
state), so their resets recover nothing (``sets=0``) and take tens of
microseconds.

Installing, swapping and revoking
=================================

``oqbpf OBJ...`` attaches every struct_ops map of the objects, policy maps
last, waits (``-t SECS``, or until SIGTERM), then asks each policy to
detach (``detach <name>`` to ``policies``) and destroys the links.

A policy map without ``.warmup`` activates its members at once. With
``.warmup = true`` the policy first warms up: its observers run, its
replacements are in place behind a switch but not called, and whatever
decided before (the defaults, or the policy it replaces) keeps deciding.
The policy calls ``bpf_oqueue_propose_ready("<replaceable>")`` when its
state is ready; the kernel then decides within one 100 ms budget from
the start of the commit: it asks the old policy to detach (it must
acknowledge by then or is revoked) and waits for every CPU to leave the
old side's calls, both at once and until the same deadline, then commits
with one store, or aborts (``aborted # commit aborted: CPUs not ready
within 100 ms``) and leaves the old policy deciding.

Replacing a running policy without a gap goes through its link:
``bpf_link__update_map()`` of the policy map's link with another policy
map, which ``oqbpf -s SECS OLD NEW`` does. Every call goes to one policy
or the other, none to the default. The two policies need different names
(an update to a policy of the same name fails with ``-EEXIST``), and a
guard of a policy name covers only that name (a guard of ``*`` covers
both).

Measured on the VM of the sample output (4 vCPUs): a warming policy
committed 17 to 28 ms after it started to warm up, including the 64
decisions it waited for; a decision guard's rejection revoked the policy
0.4 ms after it was activated (``revoke_last_us`` from rejection to
revoke: 15 to 1303 us over the runs); the observer guard revoked
``evo_tiny`` 1.7 s after activation, at its first tick in the sequential
phase; a detach or revoke took 0.8 to 25 ms from the trigger until no call
was left in the policy (``trigger_to_quiesced_us``), and the reset after
it 28 to 105 us. Resets cost more when they recover sets: measured on one
host, throwing out a policy that replaced ``lruvec_add_folio``,
``ra_window`` and ``sched_task_slice`` cost a targeted reset of 7 to 25 ms
(rebuilding the LRU lists, 1 to 4 GiB of page cache, beside memcached),
and a revocation that recovers every set (a module replacement of a
function the reachability table does not know) 250 to 350 ms, dominated
by rebuilding the block layer's queue maps, which freezes every queue.
Prefer candidates whose replaceables the table knows, so that the reset
stays targeted. An attach that follows a throw-out waits for its reset.

Running for a long time
=======================

Log state, not just results. Every window, record the policy's line in
``policies``, the ``rejections``, ``revocations``, ``revoke_last_us`` and
``kernel_rejects`` of each replaceable it touches, the ``revocations`` of
each OQueue its observers use, ``guards``, the ``last`` line of ``reset``,
and the ``oqueue:`` lines of dmesg (``policy <name> active``, ``warms
up``, ``committed``, ``revoked: <reason>``, ``reset N (<why> <name>``).

Measure against a fresh baseline. Workloads drift (data grows, caches
warm, the time of day changes the load), so compare each candidate window
with a default window just before it, and repeat rounds; alternate the
order if windows can interfere. Make windows long enough to cover every
phase of the workload (``evolve.sh`` makes a phase half a window). After a
revocation, wait for the workload's own state to recover before the next
baseline: in the sample, the sequential reader needed about a second to
ramp its readahead window back up after ``evo_tiny`` was revoked, and a
baseline started at once would have been too low.

Keep a journal, one line per window with the candidate, both windows'
metrics, how the candidate ended and why, and the raw logs beside it
(``evolve.sh -j`` and ``-l``).

Check every candidate before loading it::

  scripts/zapos/check.py --reach /tmp/b --strict CANDIDATE.bpf.o

It reports each replacement's verdict, the kfuncs each program calls and
whether they write protected state, and exits 1 on anything the kernel
would refuse; refusing early saves a load and a window.

Handle failure. A candidate revoked by a guard is a result, not an error:
journal it and go on. Rate-limit installs: each throw-out triggers a
reset, and an attach waits for the reset before it; a generator that
produces bad candidates quickly turns into a revoke storm. Back off after
several guard revocations in a row, and stop the search if guards trip
during *baseline* windows (the workload or the machine changed, not the
policy).

Resources: each candidate object holds its maps while loaded, the guards'
maps for the whole run; unload candidates when they end (``oqbpf`` does).
Deferred observers hold ``strong_len`` elements per CPU each OQueue;
weak histories ``history_len`` per CPU while observed. Policy names are
global; BPF map names are not unique, so ``evo_workload -m`` writes the
first map it finds of that name.

Upgrading the kernel: rebuild every object against the new ``vmlinux``
(struct_ops types and kfuncs are resolved by name and BTF at load time),
run ``check.py`` against the new build (verdicts follow the call graph,
which changes), and start a new baseline series: results across kernels
are not comparable.

A worked example
================

``tools/oqueue/evolution/`` has everything:

``evo_workload.c``
  A toy long-running workload: reads a large file or block device in
  phases that alternate every ``-p`` seconds between sequential 16 KiB
  reads and runs of eight 4 KiB reads starting at random pages, keeping
  the page cache cold with ``posix_fadvise(POSIX_FADV_DONTNEED)``. Every
  second it prints throughput and read-latency percentiles (the
  tail-latency probe) and, with ``-m``, publishes them to a BPF map.
``evo_cand.bpf.c``
  Candidates of the policy ``evo``, replacements of ``ra_window``:
  ``evo_double`` (twice Linux's window, within the bound), ``evo_half``,
  and two deliberately bad ones, ``evo_tiny`` (one page: legal, but bad
  for the workload) and ``evo_huge`` (64 times the window: out of bounds).
``evo_adapt.bpf.c``
  A policy that warms up: an observer member learns whether readers
  stream, then it proposes; it replaces ``ra_window`` and
  ``get_next_ra_size``. ``evo_b_adapt.bpf.o`` is the same under the name
  ``evo_b``.
``evo_ra_guard.bpf.c``, ``evo_slo_guard.bpf.c``
  The decision guard, and the observer and periodic guards of ``evo``.
``evolve.sh``
  The driver: starts the workload and the guards, then for each candidate
  a baseline window, install, a candidate window with the out-of-band
  guard, revoke, reset wait, settle, journal.

The existing ``tools/oqueue/bpf/ra_double.bpf.c`` and ``ra_half.bpf.c``
are replacements of no policy, so a guard of a policy name does not cover
them; the candidates here are the same decisions inside the policy
``evo``. ``tools/oqueue/bpf/ra_pace.bpf.c`` is a readahead policy with a
weak observer of CPU frequency changes that a thread of the policy polls;
it is not wired into this experiment.

``tools/oqueue/vm-test/evolution.sh`` runs it in the VM harness with
8-second windows, on a 512 MiB scratch disk that QEMU throttles to 4000
requests a second (``DRIVE_OPTS``), so that a read's latency depends on
how many requests readahead makes::

  tools/oqueue/vm-test/run.sh /tmp/b evolution.sh

Its driver line, and the output, trimmed (kernel lines are interleaved on
the console)::

  # evolve.sh -w 8 -o / -j /tmp/journal -l /tmp/evo /dev/vda \
        evo_double evo_half evo_adapt evo_tiny evo_huge
  evolve: workload pid 90, guards:
  evolve:   policy evo bpf observers=1 timers=1 revocations=0
  evolve:   policy evo bpf observers=0 timers=1 revocations=0
  evolve:   decision ra_window bpf rejections=0 bpf__oqueue_guard_ra_window_check
  evolve: ra_window guards: "bpf__oqueue_guard_ra_window_check"
  evolve: round 1 evo_double baseline:  seq_mbps runs_mbps p50_us p99_us = 524 32 7 1124
  [   10.724753] oqueue: policy evo active
  evolve: round 1 evo_double: active after 0.1 s
  evolve: round 1 evo_double candidate: seq_mbps runs_mbps p50_us p99_us = 524 44 3 1133
  [   18.863291] oqueue: policy evo detached
  [   18.882365] oqueue: reset 1 (operator evo, 1 requests): trigger_to_quiesced_us=18969 ... total_us=59 ... sets=0 ...
  evolve: round 1 evo_half baseline:  seq_mbps runs_mbps p50_us p99_us = 524 32 7 1122
  evolve: round 1 evo_half candidate: seq_mbps runs_mbps p50_us p99_us = 74 28 37 1129
  evolve: round 1 evo_adapt baseline:  seq_mbps runs_mbps p50_us p99_us = 524 33 7 1131
  [   47.173880] oqueue: policy evo warms up to take over from the defaults
  [   47.195002] oqueue: policy evo committed
  [   47.200148] oqueue: policy evo replaces the defaults
  evolve: round 1 evo_adapt candidate: seq_mbps runs_mbps p50_us p99_us = 524 30 8 1143
  evolve: round 1 evo_tiny baseline:  seq_mbps runs_mbps p50_us p99_us = 524 32 7 1121
  [   65.398577] oqueue: policy evo active
  [   67.100401] oqueue: policy evo revoked: guard: workload mean read latency over SLO
  [   67.104754] oqueue: reset 4 (guard evo, 1 requests): trigger_to_quiesced_us=4278 ... total_us=50 ...
  evolve: round 1 evo_tiny candidate: seq_mbps runs_mbps p50_us p99_us = 313 33 24 1151
  evolve:   policies: evo revoked ra_window # guard: workload mean read latency over SLO
  evolve: round 1 evo_huge baseline:  seq_mbps runs_mbps p50_us p99_us = 523 32 6 1124
  [   83.612727] oqueue: policy evo active
  [   83.613112] oqueue: policy evo revoked: guard of ra_window rejected 2048
  evolve: round 1 evo_huge: revoked after 0.1 s
  evolve:   policies: evo revoked ra_window # guard of ra_window rejected 2048
  evolve: guards at the end:
  evolve:   policy evo bpf observers=1 timers=1 revocations=1 # workload mean read latency over SLO
  evolve:   policy evo bpf observers=0 timers=1 revocations=0
  evolve:   decision ra_window bpf rejections=2 bpf__oqueue_guard_ra_window_check

The journal (one line per candidate: time, round, candidate, the
baseline's and the candidate's sequential MB/s, runs MB/s, mean p50 and
mean p99 in microseconds, seconds to active, final state, rejections and
revocations of ``ra_window`` during the window, reason)::

  1797038583 1 evo_double 524 32 7 1124 524 44 3 1133 0.1 active 0 0 #
  1797038602 1 evo_half 524 32 7 1122 74 28 37 1129 0.1 active 0 0 #
  1797038620 1 evo_adapt 524 33 7 1131 524 30 8 1143 0.1 active 0 0 #
  1797038638 1 evo_tiny 524 32 7 1121 313 33 24 1151 0.1 revoked 0 0 # guard: workload mean read latency over SLO
  1797038648 1 evo_huge 523 32 6 1124 0 0 0 0 0.1 revoked 2 1 # guard of ra_window rejected 2048

and ``ra_window``'s counters afterwards::

  rejections: 2
  revocations: 1
  revoke_last_us: 359

Reading it:

- the sequential phase is bound by the throttled device (4000 requests of
  128 KiB, the 32-page maximum window, is 524 MB/s), so no candidate can
  beat Linux there, and halving the window costs 86 % of it;
- in the runs phase, ``evo_double`` gains a third (32 to 44 MB/s),
  presumably because Linux opens a stream with a 4-page window
  (``get_init_ra_size()`` of a 1-page read) and ramps it up, so a run of 8
  pages takes two readahead requests where 8 pages at once take one (not
  measured per request);
- ``evo_adapt``'s hypothesis, smaller windows for short runs, was wrong
  (33 to 30 MB/s): the next candidate should start from ``evo_double``;
- ``evo_tiny`` respects every bound but made a sequential read wait for
  the disk; the observer guard revoked it at its first tick of the
  sequential phase, and the window's numbers mix it with the recovery
  after it (the journal marks it revoked, so it is not compared);
- ``evo_huge`` asked for 2048 pages: the decision guard rejected the first
  call (which got Linux's window), and the one after it before the revoke
  completed; it never ran a window. The reset after each recovered no set.
- p99 does not move: under the throttle, the slowest 1 % of reads wait one
  request's slot whatever the policy, which is why the guards use the mean
  and the median. Choose guard metrics from measurements of your
  workload, not from habit.

The test then replaces a running policy in place, ``evo`` (``evo_double``)
by ``evo_b`` (``evo_adapt``, which warms up while ``evo`` decides)::

  # oqbpf -s 3 -t 4 /evo_double.bpf.o /evo_b_adapt.bpf.o
  [   89.872962] oqueue: policy evo_b warms up to take over from evo
  [   89.893847] oqueue: policy evo_b committed
  [   89.901901] oqueue: policy evo_b replaces evo
  -- at 4 s
  evo inactive ra_window
  evo_b active ra_window,get_next_ra_size

Cookbook
========

Replace ``get_next_ra_size`` (a replaceable made in place, with a kfunc
default to fall through to)::

  extern unsigned long
  oqueue_replaceable_get_next_ra_size(struct file_ra_state *ra,
                                     unsigned long max) __ksym;

  SEC("struct_ops/my_next")
  unsigned long BPF_PROG(my_next, struct file_ra_state *ra, unsigned long max)
  {
          unsigned long def = oqueue_replaceable_get_next_ra_size(ra, max);

          return ra->size >= max / 2 ? max : def;
  }

  SEC(".struct_ops.link")
  struct oqueue_replacement_get_next_ra_size my_next_ops = {
          .replace = (void *)my_next,
          .policy = "evo",
  };

  SEC(".struct_ops.link")
  struct oqueue_bpf_policy my_policy = { .name = "evo" };

An arg-rewriter and its guard (``tools/oqueue/bpf``)::

  # oqbpf arg_rewriter_guard_ra.bpf.o &        # whoever answers for ra_window
  # oqbpf -t 60 rw_half.bpf.o
  # cat /sys/kernel/oqueue/arg_rewritables

Observe only, to form a hypothesis (``tools/oqueue/bpf/observe.bpf.c``
counts ``ra_window``'s decisions from its exit OQueue; ``oqbpf`` prints
the counters when it exits)::

  # oqbpf -t 30 observe.bpf.o
  # oqcat -f /sys/kernel/oqueue/fn/oqueue_replaceable_ra_window/exit/weak_observe

A guard of a policy name, installed first and left running::

  # oqbpf evo_ra_guard.bpf.o evo_slo_guard.bpf.o &
  # cat /sys/kernel/oqueue/guards
  policy evo bpf observers=1 timers=1 revocations=0
  policy evo bpf observers=0 timers=1 revocations=0
  decision ra_window bpf rejections=0 bpf__oqueue_guard_ra_window_check

Check before loading (from the source tree, against the build)::

  $ scripts/zapos/check.py --reach /tmp/b tools/oqueue/evolution/evo_adapt.bpf.o
  tools/oqueue/evolution/evo_adapt.bpf.o: OK (bpf)
      map adapt_obs: observer, policy evo, path fn.oqueue_replaceable_ra_window.entry
          entry adapt_seen -> bpf_oqueue_propose_ready
      map adapt_ra_ops: replacement of ra_window, policy evo; ALLOWED; sets: -
      map adapt_next_ops: replacement of get_next_ra_size, policy evo; ALLOWED; sets: -
      ...

A refused one, ``tools/oqueue/bpf/zapos_reach4.bpf.o``, an eBPF
replacement of ``folio_mark_accessed``::

  tools/oqueue/bpf/zapos_reach4.bpf.o: VIOLATION (bpf)
      error: map zapos_reach_ops replaces folio_mark_accessed: REFUSED,
      reaches protected set mm_cpu_fbatches: ...

Build your own candidates against a kernel build like the example does::

  KDIR ?= /tmp/b
  BPF := $(abspath ../bpf)
  BPF_CC = clang -g -O2 -target bpf -D__TARGET_ARCH_x86 \
          -I$(BPF) -I$(BPF)/build -I$(BPF)/build/include

  %.bpf.o: %.bpf.c $(BPF)/build/vmlinux.h
          $(BPF_CC) -c $< -o $@

  $(BPF)/build/vmlinux.h:
          $(MAKE) -C $(BPF) KDIR=$(KDIR) $@ $(BPF)/build/libbpf/libbpf.a

Limits
======

- BPF replacements, decision guards and arg-rewriters cannot sleep:
  replaceables are called from atomic context too. Observer callbacks in
  deferred mode (of policies and guards), the ``tick`` of a guard, and the
  ``run()`` of a thread or a guard, may be sleepable.
- BPF programs read kernel objects; they change kernel state only through
  what they return, the arguments an arg-rewriter writes (integers and
  enums, never pointers), and side-action kfuncs, which only the
  ``replace()`` programs of the replaceables their subsystem lists may
  call: not observers, not guards.
- Arguments that are pointers to non-struct types reach a program as
  plain integers, so such a replaceable cannot fall through to its default
  from BPF.
- A BPF weak observer has one cursor, shared by every program that reads
  its handle, and a reader that finds another reading gets ``-EBUSY``. A
  thread's call cannot be interrupted: one over ``oqueue.thread_budget_ms``
  of CPU kills the thread when it returns and revokes its policy.
- ``oqbpf`` cannot set read-only data: thresholds are compile-time
  constants (``EVO_GUARD_FLAGS`` in the example's Makefile), or a map that
  something else writes.
- A decision guard sees one decision and its arguments: it cannot catch a
  replacement that is slow or blocks. An exit guard cannot undo the call
  it rejects. A guard of a policy name guards one name (or every policy,
  ``*``), and does not cover replacements of no policy. A policy member
  that a full ring revokes is not reported to the policy.
- One replacement per replaceable and one arg-rewriter per arg-rewritable:
  a second is refused with ``-EBUSY``. Guards of a function: up to eight.
- eBPF guards live as long as their links: when the loader (``oqbpf``)
  exits or is killed, its guards go. Keep it running for the whole
  experiment, pin the guards' links in bpffs (``bpftool struct_ops
  register GUARD.bpf.o /sys/fs/bpf/DIR``), or write the guard as a module.
- Recovery restores the kernel's structures, not the workload: what a bad
  policy did (pages evicted, I/O issued) stays done, and the workload may
  need time to recover after a revocation.
- The sample numbers come from one VM on one host with a throttled
  virtual disk; they illustrate the method, not the policies.
