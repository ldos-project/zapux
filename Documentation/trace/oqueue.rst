.. SPDX-License-Identifier: GPL-2.0

===========================
Observable Queues (OQueues)
===========================

OQueues are typed, named streams of events. Kernel code produces elements
into an OQueue, and any number of observers can watch it without the
producer's cooperation. This is a Linux port of the OQueue abstraction from
the zaperinas/Asterinas kernel, restricted to observation OQueues:
elements are produced by reference, and nobody takes them out of the queue.
On top of OQueues, zapux lets *policies*, loaded at run time as modules or
eBPF programs, take over curated kernel decisions, and lets the kernel
throw a policy out at any time and resume from state it trusts.

With ``CONFIG_OQUEUE_FPROBE``, every ftrace-able kernel function implicitly
has two OQueues, one for its entries and one for its exits, backed by an
fprobe that exists only while someone observes them. Every function can be
weakly observed; only functions a developer has marked with
``OQUEUE_STRONG_OBSERVABLE()`` can be strongly observed. With
``CONFIG_DEBUG_INFO_BTF``, arguments and return values are named and typed
from the BTF that pahole generates at build time.

Enable with ``make oqueue.config`` (see ``kernel/configs/oqueue.config``).
BTF needs pahole 1.22 or later; pass ``PAHOLE=/path/to/pahole`` to make if it
is not on ``PATH``.

Overview
========

OQueues and observers
  An OQueue is a stream of fixed-size elements. Strong observers see every
  element (inline in the producer, or deferred to a workqueue) until they
  fall behind and are revoked; weak observers read a bounded history: they
  never block a producer, but while one is attached each element costs the
  producer a copy into the history. Every ftrace-able function has an entry and an
  exit OQueue, and kernel code defines OQueues of its own at chosen points.
  Userspace reads them through oqueuefs; eBPF programs read weak observers
  through handles and may run on kernel threads of their own. See
  `Observers`_, `oqueuefs`_, `Function and defined OQueues`_, `In-kernel
  API`_ and `BPF weak observers and threads`_.

Replaceable functions
  A replaceable function is a curated decision function whose calls one
  *replacement*, a module function or an eBPF program, can take over. Its
  calls stay observable through the OQueues of its default. See
  `Replaceable functions`_, `BPF replacements and observers`_ and the
  `Catalog of replaceables`_.

Arg-rewriters
  An arg-rewriter changes the arguments an arg-rewritable function is
  called with (every replaceable is one), and the function's own body still
  runs. See `Arg-rewriters`_.

Policies and their lifecycle
  A policy is a set of replacements, arg-rewriters, observers and threads,
  attached and revoked as one. A new policy goes through WARMUP (it observes, the
  old policy or the defaults still decide), ACTIVE (it proposes, the kernel
  commits with a single store) and DETACH (it yields to the defaults). One
  100 ms budget bounds a commit's decision, and a detaching policy's
  acknowledgement. Mechanism policies hand state over
  with ``import()``/``export()``. See `Policies`_.

Guards
  Guards bound what a policy may do: a decision guard
  checks every decision of a replaceable, an exit guard every call of a
  void replaceable once it returned, an arg-rewriter guard every rewrite,
  and a guard of a policy name, or of every policy (``*``),
  (``oqueue_bpf_guard`` maps or module guards) observes OQueues, runs
  periodically or on a thread of its own, and revokes the
  policy with ``bpf_oqueue_revoke_policy()`` or ``oqueue_guard_revoke()``.
  A function may have several guards, all of which must accept a call.
  oqueuefs's ``guards`` lists every guard and what guards each policy, and
  ``oqueue.guards_required`` makes guards mandatory for eBPF policies. A
  module guard is trusted native code; an eBPF guard is loaded like any
  BPF program and can only reject a call or revoke a policy. See
  `Guards`_. `Actions`_ let eBPF replacements choose among fixed
  changes the kernel applies.

ZAPOS state tags and recovery
  ``ZAPOS_PROTECTED``, ``ZAPOS_RECONSTRUCTIBLE`` and ``ZAPOS_CACHE`` declare
  the kernel structures a policy could influence, ``ZAPOS_WRITES`` and
  ``ZAPOS_WRITES_INLINE`` their writers, and order tags how their order is
  restored. A reachability table built from the call graph refuses eBPF
  replacements whose replaceable reaches a protected or SEMANTICORDER set
  (failing closed on unreviewed indirect calls), eBPF arg-rewriters and
  actions that reach a SEMANTICORDER set, and programs that call kfuncs
  writing such sets unless they are trusted side actions
  (``KF_ZAPOS_TRUSTED``). After a policy is thrown out, the forced reset
  recovers the sets it could have written, including through kfuncs. See
  `ZAPOS tags`_.

Checking tools
  ``scripts/zapos/check.py`` vets eBPF objects, livepatches and modules
  before they are loaded; ``scripts/zapos/check-reach.py`` and
  ``tools/oqueue/livepatch/check-patch.py`` answer narrower questions. See
  `Checking policies`_, `Samples and tools`_ and `Testing`_.

Tutorial
  :doc:`oqueue-evolution` sets up an evolution-style experiment: a
  long-running workload under candidate policies that are installed,
  measured, guarded and revoked underneath it.

Trust boundary
  The code that may run under a policy falls in two tiers, and what a tool
  or an agent may add depends on the tier. eBPF code (replacements,
  arg-rewriters, observers and guards written as BPF programs) is
  untrusted: the verifier, the reachability rules and the guards bound it.
  Native code (modules, livepatches, kfuncs, ZAPOS tags and their rebuild
  functions) is trusted and needs human approval. Guards and checks are
  put in place before an evolution loop starts; with
  ``oqueue.guards_required=1`` the kernel refuses eBPF policies that have
  none. Installing and removing any of it takes root, and the kernel does
  not protect against root. See `Trust boundary`_ and `Control plane`_.

Trust boundary
==============

zapux divides what runs under a policy into an untrusted and a trusted
tier. The point of the division is that a policy search, whether by a
person, a script or an agent, can generate and replace the untrusted tier
at will, while everything that could break the kernel's own invariants
stays small, reviewed and fixed for the duration of the search.

**Untrusted: eBPF.** eBPF replacements, arg-rewriters, observers, policy
members (weak observers and threads among them) and eBPF guards. They are
loaded and removed at run time like any BPF program, without review (but
see below for the guards that bound a search). They are bounded by the
verifier (no arbitrary memory access, no unbounded loops), by a CPU budget
for each call of a thread, by the reachability rule (an eBPF replacement
of a replaceable that can write a protected structure, or one whose order
is part of its contents, is refused, and so is an eBPF arg-rewriter or
action that can influence such an order, see `Reachability`_), by the
kfunc rule (a program that calls a kfunc writing protected state is
refused unless the kfunc is a trusted side action), and at run time by
guards, which reject a decision or revoke the whole policy.
After a revocation the forced reset recovers what the policy could have
written (see `Recovery`_).

**Trusted: native code.** Everything below can write arbitrary kernel
memory, and none of it is checked by the verifier or by the reachability
table at attach time:

- kernel modules: module replacements, module guards, module observers and
  arg-rewriters, and the modules' helper code;
- livepatches that expose or refactor a decision site, including the
  decision-split patches, and the ``ZAPOS_REPLACEABLE_*`` and
  ``ZAPOS_ARG_REWRITABLE_*`` annotations in the source;
- kfuncs, above all the side actions flagged ``KF_ZAPOS_TRUSTED``, and any
  new BPF-callable helper;
- the ZAPOS state tags and everything they point to: ``ZAPOS_*`` set
  declarations, ``ZAPOS_WRITES`` and ``ZAPOS_WRITES_INLINE`` tags, rebuild,
  purge and re-sort functions, ``ZAPOS_DERIVED``/``ZAPOS_CONFIG`` entries,
  and the reviewed entries of ``scripts/zapos/indirect.txt`` and
  ``barriers.txt``.

Their effects are only as trustworthy as their review. The kernel enforces
the eBPF tier; the native tier is enforced by process. ``scripts/zapos/
check.py`` reports what a module or a livepatch adds (a replaceable that
reaches a protected set, a function it replaces that writes one) so a
reviewer sees it, but it does not stop anything from being loaded.

**Order of operations.** The trusted tier and the guards are established
before an evolutionary loop begins, not during it:

1. Native extensions the experiment needs (a new replaceable site, a
   decision-split livepatch, a new kfunc, a new tag or rebuild function)
   are written, reviewed and approved by a person, then built or loaded.
2. The guards that state the bounds of the experiment are installed:
   decision guards on the replaceables it will use, arg-rewriter guards,
   and guards of policy names (or of every policy, ``*``) that watch the
   workload's health. A guard is installed separately from any policy and
   stays while policies come and go (see `Guards`_). By default the kernel
   does not enforce this order; ``oqueue.guards_required=1`` makes it
   refuse an eBPF replacement of an unguarded replaceable, and a policy
   that no guard of its name or of ``*`` guards (see `Coverage and
   guards_required`_).
3. Every candidate is checked with ``scripts/zapos/check.py`` before it is
   loaded.
4. Only then does the loop start installing candidates (WARMUP, commit,
   measure, revoke).

**Who may add what once the loop is running.**

- *A new eBPF policy or observer*: an agent may generate and load it.
- *A new eBPF guard*: an agent may propose it and load it, like any BPF
  program. A guard can only reject a call or revoke a policy, and every
  guard of a function must accept a call, so adding one makes a search
  stricter, never less safe; a faulty guard costs performance (spurious
  revocations), not correctness. Replacing or removing a guard can loosen
  the bounds, and is left to whoever installed it. Have a person review the
  guards that state the bounds of the experiment (step 2 above), and any
  guard whose revocations protect an important policy or workload: such a
  guard is a decision about what the search may do. Check a new guard with
  ``check.py``, and try it against the default policy first (install it,
  and a replacement that returns the default's own value, e.g. by calling
  ``oqueue_replaceable_<name>()``), since a guard that rejects the kernel's
  own decision revokes every candidate.
- *Any native extension*: a module, a livepatch, a new replaceable site, a
  kfunc, a new or changed ZAPOS tag, rebuild function, or review entry.
  An agent may draft one, ideally together with the guard that bounds it
  as one proposal, but it is not built or loaded until a person approves
  it. That includes changes that only widen what eBPF may do, such as
  marking a kfunc ``KF_ZAPOS_TRUSTED``, resolving an indirect call in
  ``indirect.txt``, or excusing an arg-rewriter or action in
  ``order-allow.txt``.

==================  =========  =====================================
What                Tier       Added during a search by
==================  =========  =====================================
eBPF policy         untrusted  agent, no review
eBPF observer       untrusted  agent, no review
eBPF guard          untrusted  agent may load; review the bounding ones
module, livepatch   trusted    human approval
kfunc, side action  trusted    human approval
ZAPOS tag, rebuild  trusted    human approval
indirect.txt entry  trusted    human approval
order-allow.txt     trusted    human approval
==================  =========  =====================================

Control plane
-------------

The tiers classify code. The interfaces that install and remove it are
root's, and the kernel adds no permission of its own to them:

- oqueuefs is mounted by root, every file is readable by root only, and
  ``policies``, ``guards_required`` and ``reset`` are writable by root only.
- Loading the struct_ops maps of policies, observers and guards needs
  ``CAP_BPF`` and the capabilities of loading their programs (the tools
  here run as root); loading a module or a livepatch needs
  ``CAP_SYS_MODULE``.

A process with those rights, a loader or an agent given root, can undo the
bounds of a search without loading any code:

- detach any policy, a person's included (``detach <name>`` to
  ``policies``), or destroy or update any struct_ops link, a guard's
  included (``bpftool link detach``, or by killing the process that holds
  it);
- turn the forced reset off (``enable 0`` to ``reset``: throw-outs are then
  counted as ``ignored`` and recover nothing) or change its batch;
- turn ``guards_required`` off;
- load BPF programs of other types (kprobes, fentry, ``bpf_override_return()``),
  which none of the checks here apply to: the reachability, kfunc and order
  rules and the guards cover only OQueue struct_ops maps;
- unload a module guard, or load a module.

An eBPF guard lives as long as its struct_ops link. ``oqbpf`` holds its
links in its own process: when it exits, or is killed, its guards are
detached (``oqueue: ... no longer guards ...`` in dmesg) and nothing else
notices. To keep guards beyond the loader, pin their links in bpffs, e.g.
``bpftool struct_ops register GUARD.bpf.o /sys/fs/bpf/guards``, which
registers every struct_ops map of the object and pins each link under that
directory (it registers them in the object's order, so use it for guard
objects, not for policies whose policy map must come last); a pinned link
stays until it is unpinned (``rm``) and closed, or detached. Root can still
remove it. A module guard lives until its module removes it or is unloaded.

So the kernel does not protect a search against root. To bound an agent,
do not give it root: give it a small privileged service of your own that
runs ``check.py`` on what the agent submits, loads only what passes and
what the agent may load, and holds (or pins) the guards, and keep
``reset``, ``guards_required``, module loading and other BPF program types
out of the agent's reach.

Observers
=========

Strong observers
  Native/BPF callbacks have two execution modes. Inline callbacks run inside
  ``oqueue_produce()`` and must not sleep. Deferred callbacks receive copied
  elements on a workqueue and may sleep; all of an OQueue's deferred callbacks
  read one bounded ring per CPU (``oqueue.strong_ring_len`` elements, 4096 by
  default; ``oqueue_set_strong_len()`` overrides it per OQueue for observers
  and deferred rings created afterwards, and ``metadata.yaml`` reports it as
  ``strong_len``). Userspace streams have a bounded ring each. A full ring revokes
  the observer instead of blocking producers. Userspace reads then drain what
  was accepted and get ``-ESTALE``; a revoked deferred callback is not called
  again. Inline callbacks have no ring or backlog revocation.
  Blocking producer backpressure is not provided: events may come from NMI.
  An OQueue may refuse strong observers (``-EPERM``); function OQueues do so
  unless the function is strongly observable, see below.

Weak observers
  Never block a producer and are never revoked. An OQueue keeps a history of its most recent
  elements (``oqueue.history_len``, 1024 by default), and weak observers
  read whatever is still in it. Elements overwritten before a weak observer
  gets to them are lost. The history is per CPU by default, so producers on
  different CPUs share nothing; a weak observer may ask for a single global
  history instead, in production order. A function OQueue keeps each history
  only while weak observers of it are attached, as in Asterinas, so strong
  observation alone never writes one. Other OQueues always keep a global one.
  While a history is kept, every element costs its producer one copy into
  it (two if both a per-CPU and a global history are kept), however many
  weak observers read it; on a function OQueue the producer also runs the
  fprobe, which is enabled only while it is observed. A weak observer
  waiting for elements (``poll()``, ``bpf_oqueue_weak_wait()``) adds a
  check and, when one is waiting, an IRQ work to wake it.
  From eBPF, a ``struct oqueue_bpf_weak_observer`` map is a weak observer
  that programs read through its handle (see `BPF weak observers and
  threads`_).

oqueuefs
========

::

  mount -t oqueue none /sys/kernel/oqueue

The tree is computed on every lookup. An OQueue created with
``oqueue_create("a.b.c", ...)`` appears as the directory ``a/b/c``. Function
OQueues appear as ``fn/<symbol>/entry`` and ``fn/<symbol>/exit``. Listing
``fn/`` shows every ftrace-able function in vmlinux and loaded modules.
Static functions that share a name are probed together. A function's
addresses are looked up again whenever its fprobe is registered, so module
functions keep working across unload and reload; while a module is not
loaded, its functions are absent.

The root also contains:

``strong_functions``
  The strongly observable functions (see below).

``replaceables``
  The replaceable functions (see "Replaceable functions"), one per line
  with the current replacement or ``-``::

    ra_window pf_ra_window [oqueue_prefetch]
    get_next_ra_size -

``arg_rewritables``
  The arg-rewritable functions (see "Arg-rewriters"), one per line with
  the current arg-rewriter or ``-``.

``policies``
  The policies and their states (see "Policies"); writing ``detach
  <name>`` detaches one (see "Detaching"). It has no ``poll()`` or other
  notification: re-read it (the tutorial's driver polls it every 100 ms
  while it waits for a state), or follow the ``oqueue: policy <name> ...``
  lines of the kernel log (activation, warm-up, commit, detach, revocation).

``guards``
  Every guard, and what guards each policy (see "Coverage and
  guards_required").

``guards_required``
  ``oqueue.guards_required``, ``0`` or ``1``; writing either sets it (see
  "Coverage and guards_required").

``reset``
  The forced reset's state; writing ``enable 0|1`` or ``batch N`` sets it,
  and nothing else is accepted (see "Forced reset"). It also counts the
  commits and detaches, and their timeouts (see "Proposing and committing").

Each OQueue directory contains:

``metadata.yaml``
  The OQueue's path, element type, history length, number of attached
  observers, whether strong observers are allowed and the number of revoked
  strong observers. Function OQueues also report the number of probed
  instances, the C prototype and argument names and types (from BTF), and
  the fprobe's state.

``strong_observe``
  Only present if the OQueue allows strong observers. Each open attaches a
  strong observer. Reads return complete CBOR data
  items, one per element. Reads block when idle (``-EAGAIN`` with
  ``O_NONBLOCK``), ``poll()`` is supported, and once the observer has been
  revoked and drained, reads fail with ``-ESTALE``.

``weak_observe``
  Each open attaches a weak observer of the per-CPU history. Elements are
  read one CPU's after another, each CPU's in production order, with no
  order between CPUs. The file position counts the elements read or skipped
  so far:

  * ``read()`` returns whole CBOR records for the elements after the cursor
    that are still in the history and advances the cursor past them. It
    also steps over elements that were overwritten before they could be
    read, so the position advancing further than the number of records
    returned tells the reader how many it missed. It returns 0 once caught
    up and never blocks. A buffer too small for one record gets
    ``-EINVAL``.
  * ``lseek(fd, -n, SEEK_END)`` moves to the n most recent elements of each
    CPU and ``lseek(fd, 0, SEEK_END)`` to the next ones to be produced.
    Other seeks, and ``pread()``, fail with ``-ESPIPE`` unless they name
    the current position.
  * ``poll()`` waits until there is an element past the cursor.

``weak_observe_global``
  The same, of the global history: elements are numbered from 0 in the
  order they are produced, and the file position is the number of the next
  element the observer wants, as in Asterinas' weak observers.
  ``lseek(fd, n, SEEK_SET)`` (or ``pread()`` at offset n) reads from element
  n, and ``lseek(fd, -n, SEEK_END)`` moves to the n most recent elements.
  Every producer then increments one shared counter.

``weak_observe_ts``, ``weak_observe_global_ts``
  The same, also asking producers for element timestamps (see below).
  Readers of the others see function OQueue elements without ``ts`` or
  ``duration`` unless another observer asked.

  A new open of any starts at the oldest element in the history. On a
  function OQueue, keeping the file open keeps the probe enabled.

Observing a function that the reader itself calls to read, such as
``vfs_read``, feeds back: each read produces a new element, so a reader
waiting to catch up never does.

All files are readable by root only; ``policies``, ``guards_required`` and
``reset`` are also writable by root (see `Control plane`_).

Function and defined OQueues
============================

Strongly observable functions
-----------------------------

Strong observation of a function is decided at build time. Mark a function
next to its definition::

  ssize_t vfs_read(struct file *file, char __user *buf, size_t count,
                   loff_t *pos)
  {
          ...
  }
  OQUEUE_STRONG_OBSERVABLE(vfs_read);

The macro records the function's address in the ``_oqueue_strong_fns``
section, much like ``ALLOW_ERROR_INJECTION()``; the module loader records a
module's section, and its functions are strongly observable while it is
loaded. The function should not be inline, since calls inlined into callers
are not observed. Currently marked: ``vfs_read``, ``vfs_write``,
``handle_mm_fault``, ``submit_bio``, ``folio_migrate_flags`` and
``__folio_split`` (through its alias ``folio_split_observed``), plus
functions of the sample modules (``oqueue_sample_work``,
``oqueue_sample_static_work``). Every replaceable's
default is marked too (see "Replaceable functions").

A strongly observable function can also produce its entry OQueue itself,
behind a static branch, instead of being probed: no ftrace, fprobe or saved
registers. Define the site and produce from the first statement::

  OQUEUE_FN_ENTRY_SITE(vfs_read);
  ssize_t vfs_read(struct file *file, char __user *buf, size_t count,
                   loff_t *pos)
  {
          OQUEUE_FN_ENTRY(vfs_read, struct file *, file, char __user *, buf,
                          size_t, count, loff_t *, pos);
          ...
  }
  OQUEUE_STRONG_OBSERVABLE(vfs_read);

``metadata.yaml`` reports ``producer: static``. (``vfs_read`` above is an
illustration; ``oqueue_sample_static_work()`` in ``samples/oqueue`` is the
site in the tree.)

Function OQueue elements
------------------------

Entry elements are CBOR maps::

  {"ts": <ns, CLOCK_MONOTONIC>, "caller": <return address>, "cpu": <cpu>,
   "pid": <pid>, "ctx": "task"|"softirq"|"hardirq"|"nmi",
   "args": {<name>: <value>, ...}}

Exit elements replace ``args`` with ``"ret"`` (the return value, omitted for
void functions) and ``"duration"`` (nanoseconds since the matching entry).

Producers read the clock only while an observer of the OQueue asks for
timestamps: a native or BPF callback observer whose mode includes
``OQUEUE_OBSERVER_TIMESTAMPS``, a reader of ``strong_observe``, or one of
``weak_observe_ts`` or ``weak_observe_global_ts``. Otherwise ``ts`` and
``duration`` are 0, and records leave
them out, also for elements produced before the reader asked.

Where the TSC is constant and nonstop, producers store raw TSC cycles, which
are cheaper to read than the clock, and every copy is converted to
CLOCK_MONOTONIC nanoseconds as it is read, by its distance from the present
(``oqueue_type.fixup``): by deferred callbacks, readers of oqueuefs and
``oqueue_weak_observe_recent()``. Inline callbacks see the producer's own
element, so an OQueue with an inline observer that asked for timestamps gets
the clock read directly, as does every OQueue with ``oqueue.fn_clock=0``.

With BTF, values are decoded by type: signed integers and enums are
sign-extended, unsigned ones are masked to their size, ``bool`` is a CBOR
boolean and pointers are addresses. Arguments are captured up to the first
one that is not passed in a single general purpose register (variadic
arguments, structs by value) or up to six; ``metadata.yaml`` then reports
``args_truncated``. Without BTF, the arguments are ``arg0`` to ``arg5`` and
all values are raw registers.

``tools/oqueue/oqcat`` prints a stream as JSON lines. For weak_observe it
also accepts ``-r N`` to start at the N most recent elements and ``-f`` to
wait for more instead of stopping, and reports how many elements it
missed::

  # oqcat -n 1 /sys/kernel/oqueue/fn/vfs_read/entry/strong_observe
  {"ts":1533758474,"caller":18446744071584844352,"cpu":0,"pid":109,
   "ctx":"task","args":{"file":18446612682165429376,"buf":4938592,
   "count":65536,"pos":0}}

and ``metadata.yaml`` describes it::

  prototype: "ssize_t vfs_read(struct file *file, char *buf, size_t count, loff_t *pos)"
  args:
    - name: file
      type: "struct file *"
    ...

Defined OQueues
---------------

Kernel code can produce an OQueue at an explicit point, with exactly the
arguments it chooses, using the function OQueue machinery::

  /* in a header */
  OQUEUE_DECLARE(sched_wakeup, pid_t, pid, int, cpu, int, prio);
  /* in one .c file */
  OQUEUE_DEFINE(sched_wakeup, pid_t, pid, int, cpu, int, prio);
  /* at the site */
  OQUEUE_PRODUCE(sched_wakeup, p->pid, task_cpu(p), p->prio);

The defined OQueue is the entry OQueue of ``oqueue_tp_sched_wakeup()``,
``fn/oqueue_tp_sched_wakeup/entry``; it is always strongly observable. Up to
six register-sized arguments are allowed. Both macros work in built-in code
and in modules.

``OQUEUE_PRODUCE()`` is a static branch, a nop until the OQueue is observed.
Observing it enables the branch instead of registering an fprobe
(``metadata.yaml`` reports ``producer: static``), and the site then builds
the ``struct oqueue_fn_entry`` itself and produces it. Unlike an fprobe, this
never drops an element to avoid recursion, and while nobody observes, the
arguments are not even evaluated. ``OQUEUE_DEFINE()`` also creates
``oqueue_tp_sched_wakeup()``, an out-of-line function that does nothing and
is never called, so that the OQueue has a name and BTF can name and type its
arguments.

That function must keep its prototype through optimization: with only
``noinline``, GCC deletes calls to an empty function, and clang stops loading
arguments the body does not use; with a body, GCC still clones the function
for constant arguments (``.constprop``). It therefore consumes each argument
in an ``asm`` statement and is marked ``noipa`` on GCC, which forbids
interprocedural analysis, cloning and folding.

``<linux/oqueue_events.h>`` defines these, the first ones next to the
tracepoints of the same names:

=========================  ====================================================
``sched_wakeup``           pid, cpu, prio of the woken task (producer: the
                           waker)
``sched_wakeup_new``       pid, cpu of a new task
``sched_switch``           prev_pid, next_pid, preempt, prev_state, prev_prio,
                           next_prio
``futex_pi_block``         uaddr, owner, owner_prio, waiter_prio (producer: the
                           waiter)
``futex_pi_wait_end``      uaddr, waited_ns, ret
``futex_pi_handoff``       uaddr, to, to_prio (producer: the old owner)
``block_rq_complete``      dev, sector, bytes, op, error, latency_ns
``lru_scan_count``         lruvec, priority, balance, lru, nr: folios reclaim
                           will scan on one LRU list (from
                           ``get_scan_count()``)
``dirty_limits``           memcg, avail, thresh, bg_thresh of a writeback
                           domain (from ``domain_dirty_limits()``)
``wb_pos_ratio``           wb, dirty, limit, wb_dirty, pos_ratio: a writeback's
                           dirty rate scale (from ``wb_position_ratio()``)
``ra_shrink_eio``          ra, ra_pages after a read error shrank readahead
``sugov_iowait_boost``     cpu, boost: schedutil's IO wait boost of a CPU
``wb_limits``              wb, wb_thresh, wb_bg_thresh, wb_dirty of a writeback
``wb_write_bandwidth``     wb, bw, avg: a writeback's estimated write bandwidth
``wb_dirty_ratelimit``     wb, ratelimit, balanced: a writeback's dirty rate
                           limit
``preempt_equal``          cpu, curr, pid, dl: curr rescheduled to make way for
                           a task of equal RT priority or deadline
``vmpressure_critical``    memcg, prio: reclaim signals critical pressure
``zone_wmarks``            zone, min, low, high, promo watermarks
``ext4_mb_best_extent``    group, start, len, goal_len: ext4's best free extent
                           so far
=========================  ====================================================

``mm/memory.c`` also defines ``numa_hint_fault`` (pfn, folio_pfn, nr_pages,
nid, address, writable: one NUMA hinting fault), and the sample module
defines ``sample_tick``. Kernel code that is not a function OQueue can also
create OQueues with ``oqueue_create()``: md RAID-1's completion OQueues
(below).

In-kernel API
=============

See ``include/linux/oqueue.h``. ``oqueue_produce()`` is lock-free and safe to
call from any context, including NMI.

.. code-block:: c

  struct oqueue *oqueue_create(const char *path,
                               const struct oqueue_type *type,
                               unsigned int history_len);
  int oqueue_set_strong_len(struct oqueue *q, unsigned int len);
  void oqueue_destroy(struct oqueue *q);
  void oqueue_produce(struct oqueue *q, const void *elem);
  #define OQUEUE_STRONG_OBSERVABLE(fname)

  struct oqueue *oqueue_find(const char *path);	/* e.g. "fn.vfs_read.entry" */
  void oqueue_put(struct oqueue *q);

  struct oqueue_callback_observer *
  oqueue_attach_observer(struct oqueue *q, enum oqueue_observer_mode mode,
                        oqueue_observer_fn fn, void *data);
  void oqueue_detach_observer(struct oqueue_callback_observer *o,
                             struct oqueue_callback_stats *stats);
  bool oqueue_callback_revoked(struct oqueue_callback_observer *o);

  unsigned int oqueue_weak_observe_recent(struct oqueue *q, unsigned int n,
                                          void *elems, bool *valid);
  struct oqueue_weak_observer *
  oqueue_attach_weak_observer(struct oqueue *q, bool timestamps);
  bool oqueue_weak_observer_next(struct oqueue_weak_observer *w, void *elem);
  void oqueue_detach_weak_observer(struct oqueue_weak_observer *w);

``oqueue_weak_observe_recent()`` copies the most recent elements still in
the history, from any context; ``oqueue_attach_weak_observer()`` makes a weak
observer that kernel code polls on its own cadence with
``oqueue_weak_observer_next()``, which reads the per-CPU histories and
returns false once caught up (see ``<linux/oqueue.h>``).

``OQUEUE_OBSERVER_INLINE`` preserves synchronous strong observation:
``fn(elem, data)`` runs inside the producer, possibly in NMI or with scheduler
or futex locks held. It must be lock-free and must not sleep. Either mode may
be or'd with ``OQUEUE_OBSERVER_TIMESTAMPS`` for elements with timestamps.

``OQUEUE_OBSERVER_DEFERRED`` copies the fixed-size element once, into a
preallocated bounded ring of the producer's CPU that all of the OQueue's
deferred observers read, each with its own cursor per CPU. Producers on
different CPUs share no cache line, observers cost producers nothing each,
and producers use no bus-locked instruction or memory barrier: only their
own CPU, with preemption disabled, writes its ring. Producers notify the
OQueue's workers only once one has gone idle, through lazy IRQ work that
schedules the workqueue drains at the next tick, or at once when a ring is
more than half full: a callback may run up to a tick after its event. A
producer that misses a worker going idle is caught by that worker's re-check
an RCU grace period later. The callback itself runs in process context,
without queue locks or an RCU read-side critical section, and may sleep. One
observer's callbacks are serialized, each CPU's in production order; elements
from different CPUs have no delivery order, nor have different
OQueues/observers. Event timestamps retain their producer-time meaning.

Copying pointer bits does not retain the pointed-to object. Deferred callbacks
must use scalar snapshots or independently obtain a valid reference through
an appropriate interface; they must not dereference historical raw pointers
as if still live. The element pointer is valid only during the callback.
``current`` is a worker, not the original producer; use event identity fields
when attributing events.

Backlog overflow revokes only the lagging deferred observer: a producer about
to overwrite an element it has not read revokes it first. A revoked observer's
callback is not called again; the elements it had not read are lost, and its
``queued`` count equals ``delivered``. This is bounded-backlog pressure
handling, not a global memory shrinker. Revocation cannot interrupt an already
running/sleeping callback.
Callbacks may themselves generate observed events, notably scheduler events;
these are not silently filtered and can increase work or cause revocation.

Both modes require strong-observation eligibility. Attach/detach may sleep.
Detach must not be called from the observer's own callback. It removes the
observer, waits for producers/notifications, drains callbacks, fills optional
stable ``queued``, ``delivered`` and ``revoked`` statistics, then frees it.
No callback runs after detach returns; callback sleep duration therefore bounds
neither detach latency nor unload time. Inline statistics have zero queue counts.
Destroying a queue does not detach observers: their owners must detach before
freeing callback code/data.

Function elements remain ``struct oqueue_fn_entry`` / ``struct oqueue_fn_exit``.
For defined OQueues, ``oqueue_decode_<name>()`` unpacks entries into
``struct oqueue_args_<name>``, and ``OQUEUE_FIND(name)`` finds the queue.

``samples/oqueue`` (``CONFIG_SAMPLE_OQUEUE``) has the sample modules listed
in "Samples and tools". ``oqueue_observe_modes`` exercises actual sleeping
callbacks, snapshot copying, ordered delivery, bounded-backlog
revocation/drain, repeated attach/detach and queue destruction.
``tools/oqueue/vm-test/observers.sh`` runs it twice and checks
ordinary/sleepable BPF callbacks plus invalid mode/member rejection.

``oqueue.fn_clock`` (``/sys/module/oqueue/parameters/fn_clock``) selects
element timestamps: 0 ``ktime_get_mono_fast_ns()``, 1 raw TSC converted when
read, where usable (default).

Replaceable functions
=====================

A replaceable function is a curated function whose calls a module can take
over, as a replacement. ``<linux/oqueue_replace.h>`` defines them::

  /* in a header */
  ZAPOS_REPLACEABLE_DECLARE(ra_window, unsigned long,
                            struct readahead_control *, ractl, ...);
  /* in one .c file, with the default body */
  ZAPOS_REPLACEABLE_DEFINE(ra_window, unsigned long,
                           struct readahead_control *, ractl, ...)
  {
          return proposed;
  }
  /* to call it */
  size = ZAPOS_REPLACE(ra_window, ractl, ...);

An existing function becomes replaceable in place: the signature line of its
definition is replaced, and its name, callers and body stay::

  ZAPOS_REPLACEABLE_FN(static, inactive_is_low, bool,
                       struct lruvec *, lruvec, enum lru_list, inactive_lru)
  {
          ...
  }

The first argument is the function's storage class (``static``, ``static
inline`` or empty). Replaceable names are global, so a static function whose
name another replaceable already has is given its own::

  ZAPOS_REPLACEABLE_FN_AS(static, too_many_isolated,
                          compaction_too_many_isolated, bool,
                          struct compact_control *, cc)

Attributes that must follow the parameter list, such as ``__must_hold()``
for clang's context analysis, go in parentheses to
``ZAPOS_REPLACEABLE_FN_ATTRS(storage, name, ret, (attrs), ...)``, which
applies them to the function, its body and the out-of-line default.

A static inline function in a header becomes replaceable with
``ZAPOS_REPLACEABLE_INLINE()`` in place of its signature line, and
``ZAPOS_REPLACEABLE_INLINE_DEFINE()``, with the same arguments, in one .c
file that includes the header, which holds what must be defined once.

Each macro has a ``_VOID`` form for functions that return void, without the
return type (``ZAPOS_REPLACEABLE_FN_VOID(static, get_scan_count, ...)``).
Their exit elements carry no return value, and many decide by writing
through their arguments (``get_scan_count()`` fills ``nr[]``) or updating
state, so such a function produces its decision itself with a defined
OQueue, ``OQUEUE_PRODUCE()`` where it writes it, for observers to see. A
replacement that makes the decision instead should produce the same OQueue.

While there is no replacement, a call costs static branches that are nops and
the default body: inlined for ``ZAPOS_REPLACEABLE_FN()``, a direct call to
``oqueue_replaceable_ra_window()`` for ``ZAPOS_REPLACE()``. While there is
one, the call goes to the replacement through a static call. A module attaches
a function with the same prototype::

  err = oqueue_attach_replacement(ra_window, my_ra_window);  /* -EBUSY if taken */
  oqueue_detach_replacement(ra_window, my_ra_window);

Only one replacement is attached at a time. It can return its own value, or
call ``oqueue_replaceable_<name>()`` to fall through to the default. It runs
in the caller's context, and may sleep if the caller may: each replaceable
has an SRCU-fast ``srcu_struct``, calls into the replacement are its read-side
critical sections, and detaching waits for them with ``synchronize_srcu()``.
Calls from where RCU is not watching get the default. A module that unloads
with its replacement attached is detached with a warning.

Every call is observable through the function OQueues of the default body,
``fn/oqueue_replaceable_<name>/{entry,exit}``, whoever handles it. Both are
produced at the call site behind static branches, like ``OQUEUE_PRODUCE()``,
both are strongly observable, and the exit element carries the replacement's
return value. Their ``metadata.yaml`` names the current replacement.

``<linux/oqueue_replaceables.h>`` declares the replaceables called with
``ZAPOS_REPLACE()``:

============================  ==================================================
``ra_window``                 size in pages of a readahead window: ractl,
                              req_count, proposed (Linux's size, which the
                              default returns), max_pages, async
``sched_pick_fair_task``      index among eligible tasks from the leaf CFS
                              runqueue (index 0 is Linux's EEVDF choice)
``sched_select_cpu``          the CPU a waking or forking task goes to, or
                              negative for Linux's choice (checked: allowed
                              and active)
``sched_wakeup_may_preempt``  whether a woken task may preempt the running
                              one: 0 lets it run on, non-zero takes Linux's
                              decision
``sched_task_slice``          the slice (ns) a task asks for when its slice is
                              renewed, clamped to 100 us .. 100 ms; read at
                              its use (see "The read-site rule and the
                              registry")
============================  ==================================================

The others are functions made replaceable in place, in mm, the scheduler,
ext2/ext4, dcache, md and the block layer. ``replaceables`` in oqueuefs
lists those of the running kernel, and the `Catalog of replaceables`_
lists every one in the tree with its purpose, context and eBPF verdicts.

For ``sched_pick_fair_task``, the scheduler passes at most eight eligible
tasks, with their PID, TGID and
current wait age. The replacement returns an index, not a task pointer; Linux
maps a valid index back to its scheduler-owned task and performs the state
transition. An invalid index falls back to EEVDF. Wait age is zero unless
scheduler statistics are compiled in and enabled. The
``samples/oqueue/oqueue_sched_policy.c`` module demonstrates a runtime C
replacement that prefers one TGID and a guard that falls back to EEVDF when
another TGID has waited past a configured bound.

Page reclaim's data structure and its per-folio decisions are replaceable
too, so a reclaim implementation can be loaded at runtime:
``lruvec_add_folio``, ``lruvec_add_folio_tail`` and ``lruvec_del_folio``
(every folio that enters, leaves or moves within a lruvec's lists),
``lruvec_scan_list`` (the list reclaim scans), ``lru_candidates`` (the
candidates reclaim isolates first, see "Actions"), ``lru_add`` (a folio
added from a folio_batch), ``folio_mark_accessed``,
``folio_inactive_verdict``, ``folio_keep_active`` and ``inactive_is_low``.
The comments at their definitions in ``include/linux/mm_inline.h``,
``mm/swap.c`` and ``mm/vmscan.c`` give their contexts and locks.
``folio_mark_accessed`` writes the per-CPU folio batches, a protected set,
so an eBPF policy may not replace it (see "Reachability" below); it
observes its entry instead, with an observer that is a member of the
policy, and Linux's default keeps running.

``samples/oqueue/oqueue_prefetch.c`` replaces ``ra_window`` with a
scheduler-aware policy: inline observers on ``sched_switch`` and
``block_rq_complete`` give each task's pages read per scheduling cycle, the
length of its cycles and the disk's read latency, and the window covers the
cycles a read takes to complete.

Readahead: which replaceable
----------------------------

Three replaceables of ``mm/readahead.c`` decide the size of a readahead
window, in this order:

- ``get_init_ra_size(size, max)``: the first window of a stream, from the
  request's size, when a synchronous readahead (a cache miss) starts at
  the beginning of the file, after a sequential miss, or for a request
  larger than the maximum. Linux rounds it up to a power of two and
  scales it.
- ``get_next_ra_size(ra, max)``: the next window of a stream, from the
  current one, when an asynchronous readahead (a read reaching the
  ``PG_readahead`` marker) ramps it up, or for interleaved reads. On the
  sequential path Linux keeps ``max(ra->size, result)``, so a replacement
  can grow the window there but not shrink it.
- ``ra_window(ractl, req_count, proposed, max_pages, async)``: last, on
  every synchronous and asynchronous readahead that set a window (after
  either of the above, or after Linux sized it from the pages already
  cached), with Linux's size as ``proposed``. Its result, clamped to
  ``[1, max(proposed, max_pages)]``, is the window read.

Use ``ra_window`` to choose the size outright: one decision covers every
path, sees whether it is synchronous (``async``), may shrink as well as
grow, and is what the samples, the decision guards of ``tools/oqueue/bpf``
and ``tools/oqueue/evolution`` and the tutorial use. Replace
``get_init_ra_size`` or ``get_next_ra_size`` to change only how Linux
starts or ramps a stream and keep the rest of its heuristic
(``oqueue_prefetch_pace`` does). If a policy replaces both kinds,
``ra_window`` sees the other replacement's result as ``proposed``. None of
them is called for forced readahead (readahead disabled, a congested
cgroup, ``POSIX_FADV_WILLNEED``) or for a small random read that leaves
the readahead state alone. The maximum itself, ``ractl_max_pages()``, is
not replaceable in the tree; ``tools/oqueue/livepatch/ra-max.patch`` makes
it so.

Replaceable functions added by livepatch
----------------------------------------

A decision that Linux codes inline with its mechanism can be made replaceable
in a running kernel: write the refactor as a source patch, and load it as a
livepatch. ``tools/oqueue/livepatch/build.sh PATCH`` runs ``klp-build``
on the patch and then builds the matching kernel. klp-build finds the
compiled functions that changed, including those the decision was inlined
into, and objtool's klp diff carries the replaceable's descriptor, sites
and static call, and its ``_oqueue_static_sites`` and ``_oqueue_strong_fns``
entries, into the livepatch module. Once the livepatch is loaded, the
replaceable is listed, observable and replaceable like a built-in one;
replacements in other modules pin the livepatch while attached. A
livepatch can likewise make an existing function strongly observable, with
an ``OQUEUE_STRONG_OBSERVABLE()`` line and no other change
(``tools/oqueue/livepatch/test-strong-annotation.py`` tests that objtool
carries it). Disable the livepatch through
``/sys/kernel/livepatch/<name>/enabled`` before unloading it.

``tools/oqueue/livepatch/ra-max.patch`` makes ``ractl_max_pages``
replaceable this way. ``tools/oqueue/livepatch/decision-split/`` holds
livepatches that split a decision-only replaceable, which reaches no
protected set, out of a function whose eBPF replacements the reachability
rule refuses (see "Reachability"), leaving the writes in default code.

Livepatch requirements
~~~~~~~~~~~~~~~~~~~~~~

Adding a replaceable, a decision split or an annotation to a running
kernel is cheap to apply but not cheap to make. It needs all of the
following:

Kernel and toolchain
  ``CONFIG_LIVEPATCH`` and ``CONFIG_KLP_BUILD`` (both in ``oqueue.config``),
  and an objtool with klp support: an architecture that has it (x86) and
  libxxhash on the build host (without it objtool is built without its
  ``klp`` command, and klp-build fails). ``CONFIG_ZAPOS_REACH`` (GCC) for
  the reachability check of what the patch adds.

The exact build tree of the running kernel
  klp-build builds the kernel twice, without and with the patch, and diffs
  the objects, so a livepatch is correct only for a kernel built from the
  same sources, with the same ``.config``, the same compiler and the same
  flags. It works in the source tree itself (not an ``O=`` directory) and
  starts with ``make clean``. ``build.sh`` then builds the rest of the
  kernel with klp-build's flags (``-ffunction-sections -fdata-sections``):
  the bzImage it leaves is the kernel to boot, and the tree it leaves,
  build products included, is the tree the next livepatch for that kernel
  is built in. A kernel built any other way, or a tree, configuration or
  compiler that has changed since, does not match. The header of
  ``tools/oqueue/livepatch/build.sh`` explains the steps.

The matching vmlinux, with BTF
  klp-build strips the module's BTF. So that a new replaceable gets its
  struct_ops types and its default as a kfunc, ``build.sh`` encodes the BTF
  of the objects the patch changes, split against the final vmlinux
  (``CONFIG_DEBUG_INFO_BTF``, pahole), and puts it in the module: it is
  valid for that vmlinux only. The new types are in the module's BTF, not in
  ``vmlinux.h``, so a BPF program declares them itself, as
  ``tools/oqueue/bpf/ra_max.bpf.c`` does.

Loading, trust and checks
  The module is loaded by root (``insmod``, ``CAP_SYS_MODULE``). It is
  trusted native code that can write any kernel memory, and needs a
  person's approval (see `Trust boundary`_). The running kernel trusts the
  replaceables it adds: eBPF replacements and arg-rewriters of them are
  *not* checked by the attach-time reachability rule. Check them before
  loading anything: ``scripts/zapos/check.py --reach BUILD PATCH`` and
  ``tools/oqueue/livepatch/check-patch.py --reach BUILD PATCH``
  (``OQUEUE_CHECK_PATCH=1 build.sh`` runs the latter, and stops on a patch
  that is not a mechanical rewrite or that adds a refused replaceable).

Transition
  Livepatch moves each task to the patched code only when none of the
  functions the patch replaces is on its stack
  (Documentation/livepatch/livepatch.rst). The transition usually takes
  seconds, but it waits as long as a task stays inside a patched function,
  and it stalls for a kernel thread that sleeps in one and never returns
  (``/sys/kernel/livepatch/<name>/transition`` stays 1). A patch can only
  replace whole compiled functions: a decision that the compiler inlined
  is exposed by replacing every function it was inlined into, so one
  inlined into code that cannot be livepatched (``noinstr`` or ``notrace``
  code, a function some task never leaves) cannot be exposed at run time.

Time and space
  The livepatch's transition takes seconds; building it is the long part. A
  ``build.sh`` run (klp-build's two builds and the final one) takes about
  10 to 15 minutes on a 16-thread host, and a prepared tree with its build
  products takes about 6 GB of disk.

One patch per run
  ``build.sh`` accepts several patches, but klp-build cleans the tree for
  each, which deletes the module built for the one before: only the last
  patch's module survives. Build one patch per run, and put every change
  one livepatch needs into that one patch. Every run also rebuilds the
  kernel, and a module matches only the kernel of its own run.

In practice, annotate at build time the sites an agent will need (the
`Catalog of replaceables`_ lists those of the tree), and keep livepatching
for the few extra sites a search finds, each reviewed and built once.

BPF replacements and observers
------------------------------

With ``CONFIG_OQUEUE_BPF`` (enabled by ``oqueue.config``; needs
``CONFIG_BPF_JIT`` and BTF), replacements and inline/deferred observers can be BPF
programs, loaded as struct_ops maps.

Every replaceable ``<name>`` is also a struct_ops type, defined by
``<linux/oqueue_replace.h>`` with the replaceable::

  struct oqueue_replacement_<name> {
          ret (*replace)(type1 arg1, ...);  /* the replaceable's prototype */
          struct oqueue_replaceable *replaceable;  /* set by the kernel */
          char policy[32];  /* see Policies, below; empty for none */
  };

Registering a map of that type attaches its ``replace`` program as the
replacement, as ``oqueue_attach_replacement()`` would (``-EBUSY`` if there is
one), and the replaceable's static call goes to the program's trampoline.
Destroying the map's link detaches it. Updating the link with another map of
the same type (``bpf_link__update_map()``) replaces the replacement in place:
every call goes to the old program or the new one, none to the default, and
the update returns once no call is still in the old one. ``replaceables``
and ``metadata.yaml`` name a BPF replacement
``bpf__oqueue_replacement_<name>_replace``::

  SEC("struct_ops/ra_double")
  unsigned long BPF_PROG(ra_double, struct readahead_control *ractl,
                         unsigned long req_count, unsigned long proposed,
                         unsigned long max_pages, bool async)
  {
          return proposed * 2;
  }

  SEC(".struct_ops.link")
  struct oqueue_replacement_ra_window ra_double_ops = {
          .replace = (void *)ra_double,
  };

Pointer arguments are trusted and can be read, not written. The default,
``oqueue_replaceable_<name>()``, is a kfunc for replacements of ``<name>`` only,
to fall through::

  extern unsigned long
  oqueue_replaceable_get_init_ra_size(unsigned long size,
                                     unsigned long max) __ksym;

Arguments that are pointers to non-struct types reach the program as plain
integers, so a replaceable that takes one cannot fall through from BPF.

The programs cannot sleep: replaceables are called from atomic context too.
The program runs inside ``rcu_read_lock()``, so falling through to a default
that may sleep is a bug that the verifier does not catch. Unlike
tracing programs, struct_ops programs have no recursion check: a call that
re-enters the program, for example from an interrupt, runs it again, as it
would a module's replacement. A replaceable whose type is ``bool`` should return
0 or 1.

Strong callback observers are ``struct oqueue_bpf_observer`` maps::

  SEC(".struct_ops.link")
  struct oqueue_bpf_observer wakeup_obs = {
          .entry = (void *)on_wakeup,  /* void (const struct oqueue_fn_entry *) */
          .path = "fn.oqueue_tp_sched_wakeup.entry",
          .mode = OQUEUE_OBSERVER_INLINE, /* default if omitted */
  };

``path`` is an OQueue's path as for ``oqueue_find()``. The program that runs
depends on the OQueue's elements: ``entry`` for a function's entry OQueue,
``exit`` (``const struct oqueue_fn_exit *``) for its exit OQueue, and
``elem`` (``const void *elem, u32 size``, read with
``bpf_probe_read_kernel()``) for others. Exactly one matching callback is
required. Invalid modes, competing callbacks or a callback of the wrong shape
fail with ``-EINVAL``; ineligible queues fail with ``-EPERM``.

An entry's ``args[]`` and an exit's ``ret`` are raw ``u64`` register
values, not decoded by type as oqueuefs decodes them: truncate each to its
argument's type before using it (``(u8)e->args[4]`` for a ``bool``,
``(int)e->ret`` for an ``int``), since the bits above a narrower type are
not guaranteed when an fprobe produced the element. ``metadata.yaml``
gives the arguments' order and types.

Or ``OQUEUE_OBSERVER_TIMESTAMPS`` into ``mode`` for elements with timestamps.
Set ``mode = OQUEUE_OBSERVER_DEFERRED`` to queue the same non-sleepable BPF
callback instead of executing it inline. To use sleepable BPF helpers,
compile with ``SEC("struct_ops.s/<program>")`` and select the corresponding
``entry_sleepable``, ``exit_sleepable`` or ``elem_sleepable`` member. These
members are rejected in inline mode; the ordinary members still reject
sleepable programs, and replacements/guards remain non-sleepable. Deferred
invocation inherits the snapshot, ordering, pressure and lifetime constraints
above, not the original producer's context or object lifetimes.

After deferred detach, the kernel logs the queue path, mode, accepted
``queued`` and completed ``delivered`` counts, and ``revoked`` status.
Performance results must include these: a faster run after revocation is not
evidence of faster full-coverage observation.

All these programs get the base BPF helpers: maps, ring buffers, time,
``bpf_probe_read_kernel()`` and so on. Replaceables of a module are struct_ops
types while it is loaded, if it has BTF.

``tools/oqueue/bpf`` has examples and ``oqbpf``, a static loader that
attaches every struct_ops map of the objects it is given, policy maps last,
waits, and prints their global variables. With ``-s``, it replaces one
object's replacements, or its policy, with another's through their links.

BPF weak observers and threads
------------------------------

Two more struct_ops types (``kernel/oqueue/bpf_weak.c``) let BPF programs
read an OQueue's weak history and run on a kernel thread of their own;
``tools/oqueue/bpf/weak.bpf.h`` declares their kfuncs.

A ``struct oqueue_bpf_weak_observer`` map is a weak observer of one
OQueue, with no programs of its own::

  struct oqueue_bpf_weak_observer {
          char name[32];       /* its handle's name, unique */
          char path[128];      /* the OQueue, as for oqueue_find() */
          u32 mode;            /* OQUEUE_WEAK_PERCPU (default) or
                                  OQUEUE_WEAK_GLOBAL, | OQUEUE_OBSERVER_TIMESTAMPS */
          char policy[32];     /* see Observers of a policy; empty for none */
          u32 elem_size;       /* set by the kernel */
          u32 handle;          /* set by the kernel: the map's ID */
          struct oqueue_weak_handle *weak;  /* set by the kernel */
  };

  SEC(".struct_ops.link")
  struct oqueue_bpf_weak_observer wk_reads = {
          .name = "wk_reads",
          .path = "fn.vfs_read.entry",
          .policy = "wkthr",
  };

Any function OQueue can be observed weakly, strongly observable or not.
With ``policy``, the map is a member of that policy (see `Observers of a
policy`_): the observer is attached when the policy starts warming up or
is activated, and detached, from a work item, when it stops; in between
it reads nothing. Without, it is attached while the map is registered.
Registering fails with ``-EINVAL`` without a name or path or with an invalid
mode, ``-EEXIST`` if the name is taken, and ``-ENOENT`` if there is no
such OQueue.

**The handle.** The map is a handle that any OQueue struct_ops program may
read: a replacement's inline code, an observer, a guard, a thread, its own
policy's or another's. A program cannot name a struct_ops map in its code
(the verifier refuses one in a program), so it looks the map up by name;
the handle is the map's ID, which ``bpftool map`` shows too::

  extern int bpf_oqueue_weak_find(const char *name__str) __ksym;
  extern int bpf_oqueue_weak_next(u32 handle, void *buf, u32 buf__sz) __ksym;
  extern int bpf_oqueue_weak_recent(u32 handle, void *buf, u32 buf__sz,
                                    u32 stride) __ksym;
  extern s64 bpf_oqueue_weak_lost(u32 handle) __ksym;

  u32 handle;
  ...
          struct oqueue_fn_entry e = {};

          if (!handle) {
                  int n = bpf_oqueue_weak_find("wk_reads");

                  if (n < 0)
                          return 10;
                  handle = n;
          }
          for (i = 0; i < 256; i++)            /* bounded work */
                  if (bpf_oqueue_weak_next(handle, &e, sizeof(e)) <= 0)
                          break;

==========================  ===================================================
``bpf_oqueue_weak_find``    the handle (``> 0``), or ``-ENOENT``; valid while
                            the map is registered
``bpf_oqueue_weak_next``    copies the oldest element still in the history
                            after the last one read, and steps past it:
                            returns its size, ``0`` once caught up,
                            ``-EAGAIN`` while its policy neither warms up nor
                            is active, ``-EBUSY`` while another program reads
                            it, ``-E2BIG`` if ``buf`` is smaller than an
                            element, ``-ENOENT`` once the map is gone (find it
                            again)
``bpf_oqueue_weak_recent``  copies the ``buf__sz / stride`` most recent
                            elements of the global history (at most 1024),
                            ``stride`` bytes apart, oldest first, without
                            moving the cursor, as
                            ``oqueue_weak_observe_recent()``: returns how many
                            (an element overwritten while it was copied is
                            left out); ``-EOPNOTSUPP`` for a per-CPU observer
``bpf_oqueue_weak_lost``    the elements produced while it was attached that
                            it never returned because they were overwritten
                            before it got to them; ``-EBUSY`` while another
                            program reads it
==========================  ===================================================

Each map has one cursor: the programs reading one handle share it, and
each element goes to one of them. ``buf`` must be initialized memory (a
zeroed stack variable, or a map value).

**Elements.** A function's entry OQueue has ``struct oqueue_fn_entry``
elements and its exit OQueue ``struct oqueue_fn_exit`` (see `Function
OQueue elements`_), with raw register values; another OQueue its own type,
of the map's ``elem_size``. ``ts`` (and an exit's
``duration``) are 0 unless some observer of the OQueue asked for
timestamps, as ``OQUEUE_OBSERVER_TIMESTAMPS`` in ``mode`` does.

**Loss and order.** The history keeps ``oqueue.history_len`` elements, per
CPU or in all. A reader starts at the oldest element still there; elements
overwritten before it reads them are skipped and counted by
``bpf_oqueue_weak_lost()``. Per CPU (the default), each CPU's elements come
in the order that CPU produced them, one CPU's after another's, and are not
merged across CPUs (ask for timestamps to order them); producers on
different CPUs share nothing. Global, they come in production order across
CPUs, and producers share one counter's cache line; only a global observer
has ``bpf_oqueue_weak_recent()``.

**Context and cost.** The four kfuncs may be called in any context, NMI
included, and never wait: a reader that finds another one reading gets
``-EBUSY`` rather than spin. Each call copies one element, or at most 1024
for ``bpf_oqueue_weak_recent()``, so a replacement that reads a bounded
number of them per call does bounded work. A function OQueue keeps its
history, and its producer runs, only while a weak observer is attached:
each call of a function no one else observes costs the probe and the copy
while the map is attached.

**ZAPOS.** The kfuncs write no ZAPOS set: what they write, the cursor and
its counts, is the map's own memory, which goes with the map. The
reachability table gives them no sets, so they are no side actions (no
``KF_ZAPOS_TRUSTED``) and recovery has nothing to do for them (they are not
recorded among a policy's kfuncs). Their one indirect call, an OQueue
type's ``fixup()`` of the reader's copy of an element, is reviewed in
``scripts/zapos/indirect.txt``.

A ``struct oqueue_bpf_thread`` map runs a program on a kernel thread of
its own::

  struct oqueue_bpf_thread {
          int (*run)(void);    /* may be sleepable */
          char name[32];       /* the thread is oq-<name>; else the policy's */
          char policy[32];     /* empty for none */
          struct oqueue_thread *thread;            /* set by the kernel */
          struct oqueue_policy_observer *member;   /* set by the kernel */
  };

  extern int bpf_oqueue_thread_sleep_ms(u32 ms) __ksym;
  extern bool bpf_oqueue_thread_should_stop(void) __ksym;
  extern int bpf_oqueue_propose_ready(const char *name__str) __ksym;
  extern int bpf_oqueue_weak_wait(u32 handle, u32 timeout_ms) __ksym;

  SEC("struct_ops.s/wk_run")
  int BPF_PROG(wk_run)
  {
          ...                 /* drain the handle, keep state in maps */
          if (seen >= 64)
                  bpf_oqueue_propose_ready("ra_window");
          return 10;          /* call again in 10 ms */
  }

  SEC(".struct_ops.link")
  struct oqueue_bpf_thread wk_thread = {
          .run = (void *)wk_run,
          .policy = "wkthr",
  };

The kernel thread is made when the map is registered and goes when it is
detached. ``run()`` is called while the policy warms up or is active (or,
with no policy, while the map is registered), first at once. It returns the
milliseconds until the kernel calls it again (1 to 3600000; less is 1), or
a negative number to end the calls until the policy starts again. It may
call ``bpf_oqueue_thread_sleep_ms()``, ``bpf_oqueue_weak_wait()`` (sleep
until the handle's OQueue has elements the observer has not read, up to a
timeout: returns 1, 0 on timeout, ``-EINTR`` if told to stop, ``-EAGAIN``
if the observer's policy stops or its map goes) and
``bpf_oqueue_thread_should_stop()``, which only the programs of threads and
guards may call (the verifier refuses them elsewhere, and only a thread's
call waits), and what any OQueue program may call, such as
``bpf_oqueue_propose_ready()``.

A thread is a sequence of calls, not one long-lived program: the kernel
cannot interrupt a BPF program, and the verifier does not let one loop for
ever, so a thread that lives as long as its policy is a series of bounded
calls, whose state lives in maps and globals, and the kernel enforces a
stop and a budget between two calls.

**Stopping.** When the policy stops (deactivated, revoked, replaced, or
no longer warming up), or the map is detached, the thread is told to stop:
a flag is cleared and the thread woken, and nothing waits for it, so a
thread cannot stretch a policy's transition past its 100 ms. In the call in
progress, ``bpf_oqueue_thread_sleep_ms()`` and ``bpf_oqueue_weak_wait()``
return ``-EINTR`` at once and ``bpf_oqueue_thread_should_stop()`` returns
true, so a call that loops should check it. The call then returns, and no
other is made; detaching the map waits for that call alone. What the call
does after the stop no longer reaches the policy: its weak observers read
``-EAGAIN``, a proposal finds no policy warming up.

**Budget.** A thread is an ordinary kernel thread, ``oq-<name>`` in
``ps``, with its CPU time in ``/proc``. Each call may use
``oqueue.thread_budget_ms`` of CPU (20 ms by default; sleeping does not
count). A call over it cannot be interrupted, but when it returns the
thread is killed (``oqueue: thread oq-<name> killed: a call took <n> us of
CPU, over its <m> ms budget``): no call is made until its policy starts
again, and the policy is revoked (``revoked # guard: thread <name> ran <n>
ms, over its budget``). Over each second, the calls may use
``oqueue.thread_share_pct`` percent of a CPU (25 by default); a thread over
that waits for the next second.

Detaching a weak observer map logs ``oqueue: weak observer <name>
path=<path> read=<n> lost=<n>``. ``tools/oqueue/bpf/weak_thread.bpf.c``
warms a policy up on a weak observer and a thread, and proposes from the
thread; ``weak_share.bpf.c`` reads one handle from a replacement and from
another object's thread; ``guard_thread.bpf.c`` is a guard on a thread
that waits on a handle; ``ra_pace.bpf.c`` is a readahead policy whose
thread polls a weak observer of CPU frequency changes.

From a module, ``<linux/oqueue_thread.h>`` gives the same threads
(``oqueue_thread_create()``, ``_start()``, ``_stop()``, ``_destroy()``,
``oqueue_thread_sleep_ms()``, ``oqueue_thread_should_stop()``), and
``oqueue_policy_add_member(p, ops, data)`` starts and stops one with a
policy.

Policies
========

A policy is a set of replacements of any replaceables, from any subsystems,
that is attached, replaced and revoked as one. A BPF replacement joins one by
naming it in its map, and a ``struct oqueue_bpf_policy`` map of the same name
activates them::

  SEC(".struct_ops.link")
  struct oqueue_replacement_ra_window double_ra_ops = {
          .replace = (void *)double_ra,
          .policy = "double",
  };

  SEC(".struct_ops.link")
  struct oqueue_replacement_get_init_ra_size double_init_ops = {
          .replace = (void *)double_init,
          .policy = "double",
  };

  SEC(".struct_ops.link")
  struct oqueue_bpf_policy double_policy = {
          .name = "double",
  };

Replacement maps that name a policy attach nothing while it is inactive.
Registering the policy map attaches all of them, or none of them with
``-EBUSY`` if one of their replaceables has a replacement. A replacement map
registered while its policy is active attaches at once, so register the
policy map last, as ``oqbpf`` does. Destroying the policy map's link
detaches them all.

Updating the policy map's link with another policy's map replaces one
policy with the other, all or nothing again: the new policy's replaceables
must be free or the old policy's. A policy has three phases, WARMUP, ACTIVE
and DETACH, and the replacement is atomic across replaceables:

1. **WARMUP.** Every replaceable either policy replaces is routed through
   its *switch*, ``oqueue_switch_<name>()``, generated with the replaceable.
   A switch reads one state, a variable of this transition shared by all
   of them and initially false, and while it is false calls the old
   policy's replacement, or the default if the old policy does not replace
   the replaceable. The new policy's replacements are in place behind the
   switch but are not called: the policy may attach observers, not
   replacements. It watches the old policy's decisions and the kernel's
   state through OQueue observers (the exit OQueue of each replaceable,
   ``fn.oqueue_replaceable_<name>.exit``, carries its decision), and builds
   its own state from them, so that it takes over warm. The guards of the
   replaceables it will replace are already attached, so its first decision
   is checked like every later one.
2. **ACTIVE.** The new policy *proposes*; the kernel *commits*: the state
   is set with a single atomic store. From then on, every call of every one
   of those replaceables goes to the new policy's replacement, or the default
   if the new policy does not replace it. Then each replaceable is pointed
   at its new replacement directly, or detached, the old policy is
   deactivated, and the switches are removed once no call is still in
   them.
3. **DETACH.** The old policy yields to the default policy (see Detaching,
   below).

A policy warms up if its map says so. Its replacement maps are ordinary
replacement maps; it observes with ``struct oqueue_bpf_observer`` maps, which
share the object's maps and global variables::

  extern int bpf_oqueue_propose_ready(const char *name__str) __ksym;

  SEC("struct_ops/lhalf_seen")
  void BPF_PROG(lhalf_seen, const struct oqueue_fn_exit *e)
  {
          if (__sync_fetch_and_add(&seen, 1) + 1 >= 100)
                  bpf_oqueue_propose_ready("ra_window");
  }

  SEC(".struct_ops.link")
  struct oqueue_bpf_observer lhalf_obs = {
          .exit = (void *)lhalf_seen,
          .path = "fn.oqueue_replaceable_ra_window.exit",
  };

  SEC(".struct_ops.link")
  struct oqueue_replacement_ra_window lhalf_ra_ops = {
          .replace = (void *)lhalf_ra,
          .policy = "lhalf",
  };

  SEC(".struct_ops.link")
  struct oqueue_bpf_policy lhalf_policy = {
          .name = "lhalf",
          .warmup = true,
  };

Observers of a policy
---------------------

A policy is its replacements, its arg-rewriters, its observers and its
threads. An observer that names a policy is one of its members::

  SEC(".struct_ops.link")
  struct oqueue_bpf_observer pace_lat_obs = {
          .entry = (void *)on_complete,
          .path = "fn.blk_mq_end_request.entry",
          .mode = OQUEUE_OBSERVER_DEFERRED,
          .policy = "pace",
  };

and so are ``struct oqueue_bpf_weak_observer`` and ``struct
oqueue_bpf_thread`` maps that name it (see `BPF weak observers and
threads`_: a weak observer is attached and a thread started where an
observer is attached, and stopped where an observer is); or, from a
module, ``oqueue_policy_add_observer(p, path, mode, fn, data)``,
``oqueue_policy_add_weak_observer(p, path, timestamps)``, which the
policy's own code polls with ``oqueue_policy_weak_observer_next()``, and
``oqueue_policy_add_member(p, ops, data)``, whose ``start()`` and
``stop()`` are called there (``<linux/oqueue_policy_observer.h>``). A
policy's observers are attached
together, all or none, when it starts warming up (it may
observe before it decides, so that it takes over with warm state, but none
of its replacements decides yet) or is activated, and are stopped together
when it is deactivated, revoked, replaced, or stops warming up; a policy
whose observer cannot attach does not warm up or activate. When it stops,
no new call goes to its observers, and they are detached from a work item;
a callback already running may still finish. One added while its policy
warms up or is active attaches at once. Destroying the observer map's link,
``oqueue_policy_remove_observer()`` or ``oqueue_policy_destroy()`` waits
for every call.

Proposing and committing
------------------------

The policy does not decide when it takes over; it only proposes, by
calling the kfunc ``bpf_oqueue_propose_ready(name)`` with a constant
string naming one of the functions it will take over, from any of its
programs (an observer, say) or a syscall program. That queues the proposal
and returns ``OQUEUE_COMMIT_QUEUED`` (1), ``-EALREADY`` if one is queued,
``-EINVAL`` if no policy warms up to take over ``name``, or, from BPF,
``-ENOENT`` if there is no such function. From a workqueue,
with the old policy still deciding, the kernel then decides within one
budget, 100 ms (``OQUEUE_POLICY_TIMEOUT_MS``) from the start of the commit.
Its waits overlap and share the budget; they do not add up:

- it asks every CPU for readiness: a CPU is ready once no old-side call
  that started on it before the commit is still running;
- it asks the old policy, if any, to detach, and waits until the deadline
  for it to acknowledge; if it does not, it is revoked in place (its
  switches call the defaults from then on; the calls still in its code
  are waited for after the decision);
- it waits until every CPU is ready, woken as the last CPU's last such
  call returns, until the same deadline.

If the CPUs are ready by then, the kernel commits, and logs ``policy lhalf
committed``. If not, it *aborts*: the switches are removed, and the new
policy is inactive, shown as ``aborted`` with the reason, which the kernel
also logs::

  lhalf aborted ra_window,get_init_ra_size,get_next_ra_size # commit aborted: CPUs not ready within 100 ms

The old policy goes on deciding, unless it had already acknowledged the
request to detach, or was revoked, in which case the defaults decide. An
aborted policy does not warm up again unless it is told to (its link
re-registered). Modules propose with ``oqueue_propose_ready(name)`` from
any context, or ``oqueue_policy_propose_ready()`` from process context,
which commits at once and returns ``OQUEUE_COMMITTED`` or
``OQUEUE_ABORT_EPOCH``.

Only these waits are outside the budget, and none of them changes the
decision:

- before the commit starts: a forced reset that runs is waited for, and so
  is the policies' mutex (held by another commit, a detach or a
  revocation, while it waits for calls as below);
- after the decision: the kernel waits, for what is left of the budget,
  for every CPU to pass the cutover, then waits for the calls still in the
  old side however long they take: SRCU grace periods of the switched
  replaceables, before the switches are removed, the old policy (or a
  revoked one) is released with its ``export()`` and the new one's
  ``import()`` runs. An aborted commit likewise waits for the calls still
  in its switches before it returns. These waits end when the calls do:
  a replacement that sleeps (a module's; eBPF replacements do not) holds
  them as long as it sleeps, since no call is ever cut short. A cutover
  not complete by the deadline is logged (``CPUs still on the old side
  100 ms after the commit began``) and counted;
- before anything can propose, warming up waits an expedited SRCU grace
  period of each switched replaceable, for calls that went straight to the
  old replacements.

oqueuefs's ``reset`` (with ``CONFIG_OQUEUE_FORCED_RESET``) shows the
budget and the counts: ``transition_timeout_ms``, ``transition_commits``,
``transition_commit_timeouts`` (aborted: CPUs not ready),
``transition_detach_timeouts`` (detach requests not acknowledged, in a
commit or not), ``transition_cutover_timeouts``, and
``transition_last_commit_us`` and ``transition_last_detach_us``: from the
start of the last commit to its decision, and from the last detach
request to its outcome.

A warming policy map registered on its own takes over from the defaults.
Until it commits, its link cannot be updated, and destroying the link
deactivates both policies. If a guard revokes the old policy, the new one
stops warming up too. Without ``.warmup``, updating the link proposes at
once; if the commit is aborted, the update fails with ``-ECANCELED``.

So once a task has made a call that the new policy handled, none of its
later calls, of any of the replaceables, goes to the old policy. Calls that
read the state before it was set can still be running the old policy's
replacements on other CPUs after it is set; the old policy is released, and
its state destroyed, only once they have returned. No call goes to the
default on the way, unless one of the policies leaves that replaceable to
it. A policy's replacement maps cannot be updated on their own. Replacements of
one BPF object share its maps and global variables, which are the policy's
state, so its observers can prepare state that the replacements use once they
take over.

oqueuefs's ``policies`` lists each policy, its state (``active``,
``warmup``, ``aborted``, ``inactive`` or ``revoked``) and its replaceables,
with what a warming policy takes over from, or the reason a policy was
aborted, revoked, or refused when it would warm up or activate (``#
refused: <why>``, e.g. a replaceable another replacement has)::

  lhalf warmup ra_window,get_init_ra_size,get_next_ra_size # from double
  double revoked ra_window,get_init_ra_size # guard of ra_window rejected 8

and ``metadata.yaml`` of a replaceable's OQueues names the policy of its
replacement. Modules make policies with ``oqueue_policy_create()``,
``oqueue_policy_add()``, ``oqueue_policy_set_state()``,
``oqueue_policy_activate()``, ``oqueue_policy_warmup()``,
``oqueue_propose_ready()``, ``oqueue_policy_propose_ready()``,
``oqueue_policy_end_warmup()``, ``oqueue_policy_replace()`` (which warms up
and proposes at once) and so on (see ``<linux/oqueue_replace.h>``).

State
-----

A policy holds only state *derived* from kernel-owned state: indices it
can rebuild from the kernel's objects, never the only reference to one.
Where a replaceable is a mechanism, so that the policy keeps kernel objects
in its own structures, ``import()`` takes them from the kernel's structures
once the policy is active (a failure revokes it: ``# import failed``), and
``export()`` gives them back once its replacements are detached, however it
goes. They run in process context with the policies' mutex held; in BPF
they are programs of the policy map (``int import(void)``,
``int export(void)``). ``oqueue_lru_for_each_lruvec()``
(``<linux/oqueue_lru.h>``) visits every lruvec, for mechanism policies,
which must keep lists per lruvec, not per node:
``samples/oqueue/oqueue_lru_identity.c`` is a policy whose ``import()`` and
``export()`` splice each lruvec's lists.

The kernel does not check what a policy's state says, or what ``export()``
gave back: a guard checks each decision, and after a revocation the forced
reset (below) rebuilds the structures a policy could have written from
state the kernel trusts.

Detaching
---------

A policy yields to the default policy when another policy commits over it,
when an administrator detaches it (writing ``detach <name>`` to oqueuefs's
``policies``), or when it is revoked. It can have its own detach protocol, a
``detach`` program in its map::

  SEC("struct_ops/drain_detach")
  int BPF_PROG(drain_detach, u32 why)
  {
          if (why == OQUEUE_DETACH_FORCED)
                  return 0;               /* already off: clean up */
          draining = 1;                   /* replacements see it */
          return 1;                       /* pending */
  }

  SEC(".struct_ops.link")
  struct oqueue_bpf_policy drain_policy = {
          .name = "drain",
          .detach = (void *)drain_detach,
  };

Its replacements are still attached when ``detach`` is called with
``OQUEUE_DETACH_REQUEST``. Returning 0 acknowledges at once; returning
``OQUEUE_DETACH_PENDING`` (1) keeps it deciding until one of its replace()
programs calls ``bpf_oqueue_detach_done(NULL)`` (the kernel supplies the
argument). ``OQUEUE_DETACH_REQUEST``, ``OQUEUE_DETACH_FORCED`` and
``OQUEUE_COMMIT_QUEUED`` are enumerators, in ``vmlinux.h``;
``OQUEUE_DETACH_PENDING`` is a ``#define``, which is not, so a BPF program
defines it or returns 1 (``tools/oqueue/bpf/detach.bpf.c``)::

  extern void bpf_oqueue_detach_done(struct bpf_prog_aux *aux) __ksym;

It must acknowledge within the same 100 ms budget: of the request, or,
when a commit asks, of the commit's start, the budget it shares with the
commit's CPUs. If it does not, or a guard rejects one of its decisions
meanwhile, it is revoked (``# did not acknowledge detach within 100 ms``).
Without a ``detach`` program, asking acknowledges at once. The write to
``policies`` returns once the policy is inactive: after at most 100 ms for
the acknowledgement, then the wait for the calls still in its code (as long
as they run).

Revocation does not need the policy's cooperation: every function it
replaced goes back to its default, its arg-rewriters are removed, and the
kernel waits for the calls already in its code to return; until then, no
other policy can take the functions it replaced. Whenever an active
policy is deactivated without acknowledging (revoked, or its links
destroyed), ``detach`` is then called once with ``OQUEUE_DETACH_FORCED``,
after its replacements are off. ``oqbpf`` asks each of its policies to detach
before it destroys their links; ``-n`` skips that.

Nothing the kernel needs depends on the protocol: the defaults take over
whenever the policy goes, so a policy must not hold kernel objects that
only it can give back. Modules use ``oqueue_policy_set_detach()``,
``oqueue_policy_detach()`` and ``oqueue_detach_done()``.

Refusals: where the reason is
-----------------------------

An attach the kernel refuses fails with an errno only: libbpf reports a
refused struct_ops map as "Operation not permitted" (``-EPERM``), "Device
or resource busy" (``-EBUSY``) or "Invalid argument" (``-EINVAL``), and
the reason is elsewhere:

- **The kernel log** (``dmesg``), for every refusal by the ZAPOS rules:
  ``refused a replacement of <c>: ...`` and ``refused an arg-rewriter of
  <m>: ...`` with the set and the call path (see "Reachability"), and
  ``oqueue: refused BPF program <prog>: it calls kfunc <k>, ...`` for the
  kfunc rule; also ``oqueue: refused a replacement of <c>: <why>`` for a
  replaceable that is taken or unguarded under ``guards_required``, and
  ``oqueue: guard map ...`` for a guard map the kernel refuses.
- **The replaceable's** ``metadata.yaml``: ``last_refusal`` says why the
  last replacement or policy was refused it (for a reachability refusal,
  ``it reaches state a policy may not write (see dmesg)``).
- **The policy's line in** ``policies``: ``inactive # refused: <why>`` when
  it would warm up or activate (a replaceable taken, a reachability
  refusal, a missing guard, an arg-rewritable that is busy).

Observer and weak observer maps with no path, competing callbacks, a
sleepable callback in inline mode, an empty name or a bad mode fail with
``-EINVAL`` and log nothing; a path that names no OQueue fails with
``-ENOENT``, and an OQueue that refuses strong observers with ``-EPERM``.
Verifier rejections are in the verifier's log, which libbpf prints.
``scripts/zapos/check.py`` gives the ZAPOS verdicts, and what
``guards_required`` would refuse, before anything is loaded (see `Checking
policies`_).

Guards
======

A guard checks what a policy does and can revoke the whole policy. It is
installed separately from any policy, by whoever answers for what it
guards, and it is how the trust boundary (see `Trust boundary`_) is
enforced while a search runs. A guard written in eBPF is loaded like any
BPF program and can only reject a call or revoke a policy, so adding one
can only tighten the bounds (review the ones that state them, see `Trust
boundary`_); a guard written as a module is native code and needs the same
approval as any module. There are
four kinds: decision guards of a replaceable that returns a value and exit
guards of a void replaceable (below), the guards of an arg-rewritable
function (see "Arg-rewriters"), and guards of policies (see "Guards of
policies"), which observe any OQueue or run periodically and revoke on any
condition they can compute, across decisions.

Decision and exit guards
------------------------

A decision guard checks every decision a replacement makes, whoever the
replacement is. It is attached separately from the replacement, so that
whoever answers for a replaceable can bound what any policy may decide.
A replaceable that returns a value has decision guards, each a
``struct oqueue_guard_<name>`` map::

  struct oqueue_guard_<name> {
          bool (*check)(ret decision, type1 arg1, ...);
          struct oqueue_replaceable *replaceable;  /* set by the kernel */
  };

or a module's function attached with ``oqueue_attach_guard(name, fn)``. The
guard runs after the replacement, in the same context and the same read-side
critical section, and may call the default, which is a kfunc for decision
guards too::

  extern unsigned long
  oqueue_replaceable_ra_window(struct readahead_control *ractl,
                               unsigned long req_count, unsigned long proposed,
                               unsigned long max_pages, bool async) __ksym;

  SEC("struct_ops/no_larger")
  bool BPF_PROG(no_larger, unsigned long decision,
                struct readahead_control *ractl, unsigned long req_count,
                unsigned long proposed, unsigned long max_pages, bool async)
  {
          return decision <= oqueue_replaceable_ra_window(ractl, req_count,
                                                         proposed, max_pages,
                                                         async);
  }

  SEC(".struct_ops.link")
  struct oqueue_guard_ra_window no_larger_ops = {
          .check = (void *)no_larger,
  };

When the guard returns false, that call returns the default's value instead,
the rejection is counted (``rejections`` in ``metadata.yaml``), and the
replacement is revoked from a workqueue soon after. If it belongs to a policy,
the whole policy is deactivated and shows as revoked. Otherwise it is
detached, and its owner's own detach later only forgets it. Calls made
between the rejection and the revoke still go to the replacement and are still
checked. The default is never checked. A guard sees only the decision and
the arguments, so it cannot catch a replacement that is slow or that blocks.

A void replaceable has no decision to check. Its guards are *exit guards*,
the same ``struct oqueue_guard_<name>`` type and ``oqueue_attach_guard()``
without the decision::

  struct oqueue_guard_<name> {
          bool (*check)(type1 arg1, ...);
          struct oqueue_replaceable *replaceable;  /* set by the kernel */
  };

An exit guard runs on every call a replacement handled, once the
replacement has returned, in the same context and read-side critical
section, before the exit OQueue's element is produced. It is passed the
call's arguments, so it sees what the call wrote through them and the state
it changed: a post-condition. ``tools/oqueue/bpf/exit_guard.bpf.c`` guards
``lru_candidates``, whose replacement proposes folios to isolate and
answers through its argument::

  SEC("struct_ops/candidates_check")
  bool BPF_PROG(candidates_check, struct lru_candidates *c)
  {
          /* Pages of the budget used, less those taken: refused proposals. */
          return c->nr_scanned - c->nr_taken <= MAX_REFUSED;
  }

  SEC(".struct_ops.link")
  struct oqueue_guard_lru_candidates candidates_guard = {
          .check = (void *)candidates_check,
  };

A pointer to a struct is read directly; a pointer to an integer type
(``get_scan_count()``'s ``unsigned long *nr``) reaches a BPF program as an
integer, and is read with ``bpf_probe_read_kernel()``. Unlike a decision
guard's, an exit guard's rejection cannot undo the call: its effect stays,
the rejection is counted and the replacement is revoked as above
(``# exit guard of <name> rejected a call`` in ``policies``). An exit guard
may not call the default, which would make the call a second time.

A replaceable may have several guards, up to ``OQUEUE_FN_GUARDS_MAX`` (8),
attached by anyone; they run in the order they were attached, and every one
must accept a call, so a permissive guard does not weaken a stricter one.
Attaching a guard that is attached already fails with ``-EEXIST``. A guard
is replaced by another with no call left unchecked by updating its BPF link
with another guard map of the same type (``bpf_link__update_map()``, which
``oqbpf -s`` does), or ``oqueue_replace_guard(name, old, new)`` from the
module that attached it: each call runs the old or the new, and none runs
neither. ``oqueue_detach_guard(name, fn)`` detaches one, waiting for the
calls in it.

Each replaceable's ``metadata.yaml`` lists its guards, ``guards: []`` or one
line per guard::

  guards:
    - {kind: decision, fn: "bpf__oqueue_guard_ra_window_check", owner: bpf, rejections: 0}

and reports which layer acted on a policy. ``rejections`` counts the calls
its guards rejected; ``revocations`` counts the revokes they caused, and
``revoke_last_us`` and ``revoke_max_us`` give the time from a rejection to the
revoke finishing (microseconds, the last and the longest). ``kernel_rejects``
counts decisions or proposals that the kernel's own checks refused or
corrected, without a guard: an action out of range (which gets
``OQUEUE_ACT_DEFAULT``) and the candidates ``lru_candidates`` proposed that
``lru_candidate_isolate()`` refused (not the ones refused only because the
request's budget was spent). Code that does such a check counts it with
``OQUEUE_KREJECT(name)``. Verifier rejections happen when the program loads,
before any replaceable is involved, so they are visible to the loader and
not counted here. ``policy_guards`` (while a policy replaces it) counts the
guards of that policy's name or of ``*``, and ``last_refusal`` says why the
last replacement or policy was refused the replaceable, or is ``null``.

Guards of policies
------------------

A decision guard sees one decision at a time. A guard of a policy sees
whatever it observes, keeps state, and revokes when that state says the
policy has gone wrong, for example when a runnable task has waited longer
than a bound, much like ``sched_ext``'s watchdog. It is a guard of a policy
*name*: installed before the policy or while it runs, it stays installed
while policies of that name come and go and replace one another, and it
revokes whichever of them is active or warming up, through the same path as
a decision guard's rejection (the policy is deactivated from a workqueue,
its observers stopped, and the forced reset rebuilds what it could have
written). The name ``*`` guards every policy: such a guard revokes every
policy that is active or warming up, and no policy may be named ``*``. A
BPF guard is a ``struct oqueue_bpf_guard`` map::

  struct oqueue_bpf_guard {
          /* an observer, as in struct oqueue_bpf_observer */
          void (*entry)(const struct oqueue_fn_entry *e);
          void (*exit)(const struct oqueue_fn_exit *e);
          void (*elem)(const void *elem, u32 size);
          void (*entry_sleepable)(const struct oqueue_fn_entry *e);
          void (*exit_sleepable)(const struct oqueue_fn_exit *e);
          void (*elem_sleepable)(const void *elem, u32 size);
          char path[128];
          u32 mode;
          u32 elem_size;                  /* set by the kernel */
          char policy[32];                /* the name of the policies it guards, or "*" */
          void (*tick)(void);             /* may be sleepable */
          u32 period_ms;
          struct oqueue_guard *guard;     /* set by the kernel */
          int (*run)(void);               /* may be sleepable */
  };

It has an observer of the OQueue at ``path``, with the same rules as an
observer map, a ``tick()`` program that the kernel calls every
``period_ms`` (1 to 3600000) from a workqueue, in process context, where it
may be sleepable (``SEC("struct_ops.s/...")``), a ``run()`` program that
the kernel calls over and over on a kernel thread of the guard's own,
``oq-<policy>``, or any of them. A map the kernel refuses (no policy name,
none of an observer, a tick and a run, a bad observer, a period out of
range) is logged with the reason. ``run()`` is a thread's (see `BPF weak
observers and threads`_): it returns the milliseconds to its next call, may
sleep and wait for a weak observer's elements, is told to stop when the map
is detached, and is held to the same CPU budget; a guard's thread over it
is killed and guards nothing more (``oqueue: a thread of the guard of
policy <name> is killed``), but the guard's other programs still run.
``tools/oqueue/bpf/guard_thread.bpf.c`` is one that waits on a weak
observer of ``ra_window``'s decisions. Its programs, and no
others (the verifier refuses the call anywhere else), may call::

  extern int bpf_oqueue_revoke_policy(const char *reason__str,
                                      struct bpf_prog_aux *aux) __ksym;

  static const char too_long[] = "a runnable task waited over 1s";

  SEC("struct_ops.s/watchdog")
  void BPF_PROG(watchdog)
  {
          if (oldest_runnable_wait() > NSEC_PER_SEC)   /* from its maps */
                  bpf_oqueue_revoke_policy(too_long, NULL);
  }

  SEC(".struct_ops.link")
  struct oqueue_bpf_guard watchdog_guard = {
          .policy = "pace",
          .tick = (void *)watchdog,
          .period_ms = 100,
  };

in any context; the kernel supplies ``aux``, so the program passes ``NULL``.
The revocation is carried out by a work item; requests made while one is
queued are folded into it, and a request while no policy of that name is
active or warming up does nothing. ``policies`` shows the revoked policy as
``revoked # guard: <reason>``. No revocation waits for a guard's code, so a
guard that runs long, a thread of its own above all, cannot hold up another
guard's revocation.

A module installs a guard with ``<linux/oqueue_guard.h>``::

  static void check(struct oqueue_guard *g, void *data)  /* oqueue_guard_timer_fn */
  {
          if (...)
                  oqueue_guard_revoke(g, "reason");     /* any context */
  }

  static int watch(struct oqueue_guard *g, void *data)   /* oqueue_guard_thread_fn */
  {
          ...                                   /* may sleep */
          return 10;                            /* call again in 10 ms; < 0 ends */
  }

  g = oqueue_policy_add_guard("pace", THIS_MODULE);   /* or "*"; ERR_PTR on error */
  err = oqueue_policy_add_guard_observer(g, "fn.blk_mq_start_request.entry",
                                         OQUEUE_OBSERVER_INLINE, fn, data);
  err = oqueue_policy_add_guard_timer(g, 100, check, data);
  err = oqueue_policy_add_guard_thread(g, watch, data);  /* its own thread */
  ...
  oqueue_policy_remove_guard(g);        /* waits for its calls */

where ``fn`` is an ``oqueue_observer_fn``, and ``oqueue_policy_revoke(p,
reason)`` revokes one policy from process context.
``samples/oqueue/oqueue_guard_watchdog.c`` is such a guard: two inline
observers keep when each task became runnable, and a periodic function
revokes the policy named by its ``policy`` parameter when a runnable task
has waited longer than ``max_wait_ms``; ``tools/oqueue/bpf/pguard.bpf.c``
is a BPF one.

A guard of a policy name guards the name, not the code: a policy that takes
another name, or none (replacements of no policy), is not covered by it.
Install a guard of ``*``, decision and exit guards of the replaceables an
experiment uses, or set ``oqueue.guards_required`` (below).

Coverage and guards_required
----------------------------

oqueuefs's ``guards`` lists every guard, one per line, first the guards of
policy names, then those of functions, then what guards each policy::

  policy <name> <owner, or bpf> observers=<n> timers=<n>[ threads=<n>] revocations=<n>[ # <last reason>]
  decision <replaceable> <owner> rejections=<n> <guard>
  exit <replaceable> <owner> rejections=<n> <guard>
  arg_rewriter <arg-rewritable> <owner> rejections=<n> <guard>
  coverage <policy> policy_guards=<n> unguarded=<member>,...|-

``policy_guards`` counts the guards of the policy's name and of ``*``;
``unguarded`` lists the policy's replaceables that have no decision or exit
guard, and its arg-rewritables (``rw:<name>``) that have no arg-rewriter
guard.

Guards are optional by default: nothing makes a policy wait for its guards.
``oqueue.guards_required`` (a boot or module parameter,
``/sys/module/oqueue/parameters/guards_required``, and oqueuefs's
``guards_required``, which reads ``0`` or ``1`` and takes either; ``0`` by
default) makes them mandatory for eBPF:

- an eBPF replacement of a replaceable with no decision or exit guard is
  refused with ``-EPERM``, whether it belongs to no policy or is a policy's
  member attaching; ``metadata.yaml`` says ``last_refusal: "it has no guard
  (guards_required)"``;
- a policy is refused with ``-EPERM`` when it would warm up or activate,
  unless a guard of its name or of ``*`` is installed and the replaceable
  of each of its eBPF replacements has a guard; ``policies`` shows it
  ``inactive`` with ``# refused: no guard of its name or of "*"
  (guards_required)`` or ``# refused: <replaceable> has no guard
  (guards_required)``.

Module replacements, which are trusted code, and arg-rewriters are not
refused. The switch is read when something attaches: turning it on does
not revoke what is attached, and detaching a guard later does not revoke
what it guarded. Every refusal is also logged. ``scripts/zapos/check.py
--require-guards`` reports the same before a candidate is loaded (see
`Checking policies`_).

Arg-rewriters
=============

A replaceable decides what a function returns. An *arg-rewriter* changes what it
is called with: a readahead window, a batch size, a limit, any argument
whose value is a tuning knob and not the identity of an element. A function
is arg-rewritable only if it is tagged so. Every replaceable is arg-rewritable, and a
function that is not replaceable is made so in place, like
``ZAPOS_REPLACEABLE_FN()``::

  ZAPOS_ARG_REWRITABLE_FN(static, name, ret, type1, arg1, ...)
  {
          ...                     /* the existing body */
  }

(``ZAPOS_ARG_REWRITABLE_FN_VOID()`` for a function that returns nothing;
``_AS(storage, fname, mname, ...)`` where the arg-rewritable's name is not the
function's.) Its arguments are the value set that arg-rewriters see, as
``struct oqueue_rw_<name>``, one member per argument. An argument that is
const-qualified at the top level cannot be arg-rewritable.

At most one arg-rewriter attaches to an arg-rewritable, as at most one replacement does to
a replaceable: a second is refused with ``-EBUSY``. In effect an arg-rewriter is a
replacement whose implementation is known to be the composition of a function
of the arguments with the original function, and it goes through the same
machinery. It runs before the function does and, for a replaceable, before
its replacement or default decides (and for a replaceable of actions, before the
action is applied, which then uses the rewritten arguments), and sees the
arguments as the caller passed them. An arg-rewriter is a module function
attached with ``oqueue_attach_arg_rewriter(name, fn)``::

  void rewrite(struct oqueue_rw_<name> *args);

or a BPF ``struct oqueue_arg_rewriter_<name>`` map, whose ``rewrite()`` program
may write only the members of integer and enum type, never a pointer. Its
``policy`` member, like a replacement's, names the policy it belongs to, or is
empty. It runs in the caller's context, in a read-side critical section of
the arg-rewritable's SRCU-fast ``srcu_struct``, so it may not sleep unless the
caller may and an
arg-rewriter that blocks blocks its own detaching. While none is attached a call
costs a static branch that is a nop. Calls from where RCU is not watching
are not rewritten.

An arg-rewritable can have *arg-rewriter guards*, up to
``OQUEUE_FN_GUARDS_MAX``, all of which must accept a rewrite, attached by
whoever answers for the function rather than for the policy, with
``oqueue_attach_arg_rewriter_guard(name, check)`` or a ``struct oqueue_arg_rewriter_guard_<name>``
map, and replaced without a gap like a replaceable's guards
(``oqueue_replace_arg_rewriter_guard(name, old, new)``, or updating the
map's link)::

  bool check(const struct oqueue_rw_<name> *orig,
             const struct oqueue_rw_<name> *proposed);

``orig`` is what the caller passed, and ``proposed`` what the arg-rewriter left.
A guard runs after the arg-rewriter, on copies, so it cannot change what it
checks, and sees the whole value set, so the arg-rewriter's changes are taken
all together or not at all. When one returns false, the arguments go back to
what the caller passed, the rejection is counted, and the arg-rewriter is
revoked from a workqueue: it is detached, and the forced reset runs (see
below). Its own detach later only forgets it. Without a guard an arg-rewriter's
changes are taken as they are, so an arg-rewritable whose arguments are not safe to
rewrite freely should have one.

An arg-rewriter may be a member of a policy, like a replacement: ``policy`` in the
BPF map, ``oqueue_policy_add_arg_rewriter(p, name, fn)`` in a module. It is then
attached when the policy becomes active, together with the policy's
replacements, and detached when the policy is deactivated or replaced. When
the guard rejects it, the whole policy is revoked, as for a replacement, so
that the policy's replacements and other arg-rewriters do not go on without it. An
arg-rewriter that belongs to no policy is attached and revoked on its own, as
above. A policy's arg-rewriters are listed in ``policies`` as ``rw:<name>``
after its replaceables. An eBPF arg-rewriter is refused only by ZAPOS's order
rule, if the function whose arguments it rewrites reaches a set whose order
is part of its contents (``ZAPOS_ORDER_SEMANTICORDER``); otherwise the
function's own body still performs its writes (see "ZAPOS tags",
"Reachability").

While a policy warms up (see "Policies" above), the runner of each of its
arg-rewritables, ``oqueue_arg_rewrite_<name>()``, is the switch of the policy's
transition, as a replaceable's ``oqueue_switch_<name>()`` is: it calls the
old policy's arg-rewriter, or none, and a policy of arg-rewriters only may propose
with ``oqueue_propose_ready_arg_rewriter(name)`` or
``bpf_oqueue_propose_ready("<name>")``. When the kernel commits, each CPU
crosses to the new policy's arg-rewriter, or none, at its next call, and the
cutover is complete when every CPU has passed the same epoch as the
policy's replacements'. A call of a replaceable runs the arg-rewriter and the
replacement through two switches, one after the other, so a call that
straddles the commit may be rewritten by the old policy's arg-rewriter and
decided by the new policy's replacement; the later calls of a task are all the
new policy's.

``metadata.yaml`` of a replaceable, and ``arg_rewritables``, report ``arg_rewriter``,
``arg_rewriter_guards`` (a list, as ``guards`` is), ``arg_rewriter_calls``,
``arg_rewriter_guard_refused`` and ``arg_rewriters_revoked``.

Actions
=======

BPF replacements only read kernel objects, so on their own they can decide
only what a replaceable returns. Two interim mechanisms let them choose how
kernel state changes, from a fixed set of changes the kernel makes on their
behalf. Both are meant to be replaced by a more general abstraction.

*Replaceables of actions* are void functions whose job is a change the
kernel must make exactly once, in one of a few ways, such as adding a folio
at the head or the tail of its LRU list. They are declared with the
``_ACT`` macros of ``<linux/oqueue_replace.h>``, with an enum of actions
numbered from 0, ``OQUEUE_ACT_DEFAULT`` being whatever the default does, and
a function that applies each one. A replacement returns an action, and the
kernel applies it, with its own locks and invariants; the function keeps its
void prototype for its callers. The verifier refuses a BPF replacement that
may return anything else, and these replaceables' defaults are not kfuncs,
since calling one would leave the program no action to return. Module
replacements may also return ``OQUEUE_ACT_DONE`` once they made the change
themselves, as the default does. Guards check, and observers of the exit
OQueue see, the action, and ``metadata.yaml`` gives the number of actions.
A replaceable whose default must always run, such as ``lru_add``, has
``OQUEUE_ACT_DEFAULT`` as its only action: its replacements can keep their own
state, but cannot skip the change.

*Side actions* are kfuncs that make one small change to an object the
replacement was passed, such as setting a folio's ``PG_referenced``. The
subsystem that offers them lists which replaceables' ``replace()`` programs
may call each one, and the verifier enforces the list when it loads them,
through ``oqueue_bpf_prog_replaceable()``. They take effect at once, so a
guard cannot undo them, and are limited to single flag operations whose
order does not matter. A side action that writes a protected ZAPOS set is
flagged ``KF_ZAPOS_TRUSTED`` (see "Reachability" below).
``mm/oqueue_bpf.c`` offers these, and read-only accessors any struct_ops
program may call (the two of ``folio_mark_accessed`` are unusable from BPF
for now: the reachability rule refuses eBPF replacements of it):

============================================  ========================
``bpf_oqueue_folio_set_referenced()``         ``folio_mark_accessed``
``bpf_oqueue_folio_clear_idle()``             ``folio_mark_accessed``
``bpf_oqueue_folio_test_clear_referenced()``  ``lru_add``
``bpf_oqueue_lru_isolate()``                  ``lru_candidates``
``bpf_oqueue_folio_pfn()``                    any (reads)
``bpf_oqueue_folio_nr_pages()``               any (reads)
``bpf_oqueue_lruvec_size()``                  any (reads)
============================================  ========================

``tools/oqueue/bpf/s3fifo.bpf.c`` is S3-FIFO page reclaim written this way,
a port of ``samples/oqueue/oqueue_lru_s3fifo.c``: ``lruvec_add_folio``
returns where a folio goes, and the per-folio state is an array map indexed
by pfn. Accesses come from an observer of ``folio_mark_accessed``'s entry,
a member of the policy, which gets the folio as an integer and computes
its pfn (``tools/oqueue/bpf/folio_raw.bpf.h``). Linux's default still sets
``PG_referenced`` and activates a folio accessed twice; the observer, which
runs before it, marks such a folio, and ``lruvec_add_folio`` returns
``OQUEUE_ACT_LRU_HEAD_INACTIVE`` for it, so it stays in S3-FIFO's small
queue, while a folio its ``folio_inactive_verdict`` replacement activated
enters the main one.

A policy can also choose reclaim's candidates in an order of its own. Linux's
LRU lists stay complete and authoritative; the policy keeps an *index* over
their folios in its maps, by pfn, never by pointer, and updates it from
``lruvec_add_folio[_tail]`` and ``lruvec_del_folio``, which run under the
lruvec's ``lru_lock``. ``isolate_lru_folios()`` first calls the
``lru_candidates`` replaceable, under the same lock, passing a ``struct
lru_candidates``: the lruvec, the list, and a budget of pages. Its replacement
proposes folios one at a time with ``bpf_oqueue_lru_isolate(c, pfn)``, which
only its ``replace()`` programs may call, and sees each answer before the next
proposal: the pages isolated, or why not (``-ENOENT`` if the pfn is not the
head of a folio on an LRU, ``-ESRCH`` if it is on another lruvec or list,
``-ERANGE``, ``-EPERM`` or ``-EBUSY`` as the list's own scan would skip it,
``-EAGAIN`` for a folio that is not ready to be freed: not up to date, locked
or under writeback, as with read-ahead in flight or the buffers of a block
device's metadata pages; ``-ENOSPC`` once the budget is spent). The kernel checks every proposal as
that scan checks the folios it finds, so a stale pfn, or any pfn at all, is
harmless, and a policy drops the entries it is told are stale. Linux's own
scan from the tail fills whatever budget is left, which is also all that
happens once the policy goes, so the policy's index needs no drain.
``tools/oqueue/bpf/mru.bpf.c`` is MRU written this way, with an intrusive
list of pfns in an array map. The list is ordered by access: a new folio goes
at the old end, and the access hook, an observer of ``folio_mark_accessed``
that holds no lock, only notes the folio's pfn in a ring that the next
candidate request drains under the lock, moving each noted folio to the
head. It indexes the page cache of regular
files only; a block device's metadata pages are hot and cannot be freed while
in use, and are left to Linux's own scan. Its ``lruvec_add_folio`` replacement
also returns ``OQUEUE_ACT_LRU_HEAD_INACTIVE`` (or ``_TAIL_INACTIVE``) for a
folio Linux marked active, such as a refault that looks like workingset or
a folio ``folio_mark_accessed``'s default activated, so that the folio
stays on the inactive list the policy evicts from. ``tools/oqueue/bpf/lfu.bpf.c`` is LFU, with one
such list per frequency class: its access hook, which runs without
``lru_lock``, only counts, atomically, and the candidate hook moves entries
whose count has changed class as it meets them, under the lock.

md RAID-1 read policies
=======================

``<linux/raid1_read_policy.h>`` makes md RAID-1's read balancing pluggable:
a module registers a ``struct raid1_read_policy`` whose ``select()`` picks the
mirror for each read, and ``raid1.read_policy=<name>`` (also writable under
``/sys/module/raid1/parameters/``) chooses the policy for arrays started
afterwards. ``linux`` (md's own ``read_balance()``, the default) and
``roundrobin`` are built in. Each member of a running array has a completion
OQueue, ``md/<array>/member<N>/completion``, whose elements carry the
member's service time, the request's total time in md, in-flight pages and
requests, request size and direction. Policies read a member's recent
completions with ``oqueue_weak_observe_recent()``. This is the Linux
counterpart of the Asterinas RAID-1 ``SelectionPolicy`` and its per-member
``bio_completion`` OQueues.

ZAPOS tags
==========

A policy may be revoked at any time, without its cooperation, and the
default policy must then resume from state the kernel can trust.
``<linux/zapos.h>`` (``CONFIG_ZAPOS``) declares every kernel structure a
policy could influence with a class, which says how it is restored after a
revocation, and an order, and tags the functions that write it; the
reachability table (``<linux/zapos_reach.h>``) uses the tags to decide which
functions an eBPF policy may replace.

Classes
-------

Each structure is declared once, in the ``.c`` file that owns it;
``type.member`` is the field that holds it (a list head, a tree root, an
array, a flexible array member):

- ``ZAPOS_PROTECTED(name, type, member, order)``: written only by code no
  policy may replace. An eBPF policy may not replace a function that writes
  it, directly or through any function it calls; after a revocation it
  holds what the kernel's own code wrote and needs no repair (the task
  list, the fd table, ext4's block bitmap);
- ``ZAPOS_RECONSTRUCTIBLE(name, type, member, order, rebuild)``: a policy's
  replacement may write it, because ``rebuild()`` rebuilds every instance
  from state the kernel trusts (the LRU lists, from each folio's flags);
- ``ZAPOS_CACHE(name, type, member, order, purge)``: losing it costs
  performance only; ``purge()`` drops every instance's contents, which are
  refilled on demand (every open file's readahead state).

Structures with no single container field (allocators, bitmaps, refcounted
objects, global variables) use ``ZAPOS_PROTECTED_VAR(name, symbol, order)``,
``ZAPOS_RECONSTRUCTIBLE_VAR(name, symbol, order, rebuild)`` and
``ZAPOS_CACHE_VAR(name, symbol, order, purge)``. ``name`` is globally unique,
``<area>_<short>`` (``mm_lru``, ``fs_fdtable``). Rebuild and purge
functions are ``void (*)(void)``, run in process context at any time, and
leave no lookup path to a freed object. Structures in drivers, sound,
architecture, cryptography and library code are protected by default.

``order`` says how the order of the elements is restored:

- ``ZAPOS_ORDER_FREE``: default code does not depend on the order (free
  lists, the fd table, whose descriptor numbers are identities, not
  positions); a policy may reorder it freely, and recovery has nothing to
  do for the order;
- ``ZAPOS_ORDER_DERIVED(resort)``: default code depends on the order, but it
  follows from state the kernel trusts (an LRU list's from per-folio
  fields, a priority, a deadline); a policy may reorder it, through a
  replacement, an arg-rewriter or an action, and recovery calls
  ``resort()`` to sort every instance again (ties may lose their order);
- ``ZAPOS_ORDER_SEMANTICORDER``: the order is part of the contents (a pipe,
  a queue of unflushed writes, the FIFO order of equal real-time
  priorities) and cannot be recomputed. What is enforced, for eBPF only and
  at attach time, from the reachability table: whatever the set's class,
  an eBPF replacement whose replaceable's default reaches a writer of it is
  refused; so is an eBPF arg-rewriter of a function that reaches one, and
  an eBPF replacement of a replaceable of actions whose applier reaches one
  (the order rule), unless ``scripts/zapos/order-allow.txt`` excuses it; and
  so is an eBPF program that calls a kfunc reaching one, unless the kfunc
  is a trusted side action (see "Reachability" below). "Reaches" is
  through the calls the walk follows, which skips the cut set
  (``barriers.txt``). Module and livepatch code is trusted and not
  checked. Such a set has no resort function and is not reconstructible
  (the boot self-check reports one that is): no rebuild could recover an
  order recorded nowhere else, so recovery does nothing for its order. A
  cache may be SEMANTICORDER: its purge drops the contents, order and all.

Writers
-------

Every function that writes a structure (inserts, removes, updates, frees
or reorders its elements) is tagged once per structure, after it, like
``EXPORT_SYMBOL()``::

  ZAPOS_WRITES(mm_lru, lruvec_add_folio);

A function that writes several structures has one tag per structure.
A writer that exists only as a ``static inline`` function or a macro in a
header (``skb_get()``, ``__skb_queue_tail()``, ``sk_mem_charge()``,
``SNMP_INC_STATS()``, ``set_ptes()``, ``vm_flags_set()``, ``folio_put()``)
cannot carry ``ZAPOS_WRITES``, whose record would be repeated in every file
that includes the header. It is tagged after its definition, in the
header, with ``ZAPOS_WRITES_INLINE(name, fn)``: no record, nothing in
``zapos/tags``; the reachability check reads it from the source.
Callers of a writer need no tag: the reachability check follows the call
graph. A policy's decision about a write is separated from the write
itself: a replaceable function returns the decision and default code that
no policy replaces performs the write (``lru_add``, a replaceable of
actions, chooses the list position; the insertion is default code), so such
a replaceable stays replaceable. Where the write cannot be separated, the
function is made arg-rewritable: the original body runs with rewritten
arguments and still performs the write (ext4's goal block).

The records cost nothing at runtime; they exist with ``CONFIG_ZAPOS``.
debugfs ``zapos/sets`` lists each set (name, class, order with its resort
function, field, rebuild or purge function, file:line), ``zapos/tags`` each
``ZAPOS_WRITES`` with its set's class and order, ``zapos/check`` the boot-time
self-check (a set declared twice, a reconstructible set without a rebuild
function, a cache without a purge function, a ``ZAPOS_ORDER_DERIVED`` set
without a resort function, a ``ZAPOS_ORDER_SEMANTICORDER`` set with a resort
function or a rebuild (reconstructible), a ``ZAPOS_WRITES`` of an
undeclared set, a function tagged twice for a set) and ``zapos/registry``
the recovery functions and registry entries with their calls.
``scripts/zapos/untagged-writer.py`` flags, best effort, direct writes to a
declared set outside a function tagged for it. It matches text, and the
unchanged tree already gives hundreds of findings, many of them members of
other types that share a set's member name: to check a new or changed tag,
compare its output on the files involved before and after the change.

Recovery
--------

After a revocation, the kernel restores each structure the policy could
have written: those the functions it replaced, or whose arguments it
rewrote, can write, directly or through their callees
(``zapos_recovery_sets()``, from the reachability table; every set when
the table does not know the function, as for a module's), and those
written by the kfuncs its eBPF programs call (``zapos_kfunc_recovery_sets()``).
For a replaceable ``<c>`` that is the region of its default
``oqueue_replaceable_<c>`` and of the function ``<c>``; for an
arg-rewriter of ``<m>`` the same names, the function made arg-rewritable
and a replaceable's default (an arg-rewritable named apart from its
function, ``ZAPOS_ARG_REWRITABLE_FN_AS()``, is not found by name: every
set). The default of a replaceable of actions has an edge to its applier
in the table (see "Reachability"), so the sets an action is applied to are
among its default's. Every ``ZAPOS_ORDER_DERIVED`` set among them is
re-sorted, whether a replacement, an arg-rewriter or an action reordered
it.
The table has kfuncs as it has every function built into vmlinux, so a
kfunc's sets are its region's. When a replacement, arg-rewriter, guard,
observer or policy map attaches (``kernel/oqueue/bpf.c``), the kernel reads
the kfunc calls in its programs (``bpf_prog_for_each_kfunc()``) and keeps,
with the replacement or arg-rewriter, or with the policy for its map's
``detach()``/``import()``/``export()`` and its observers, those whose
regions write a set recovery has work for (``zapos_fn_recoverable()``);
each throw-out passes them to the reset (``oqueue_reset_note_kfunc()``).
The policy keeps its observers' and map's kfuncs while it exists, and a
replacement replaced through its link keeps those of both programs. A guard,
or an observer of no policy, that calls such a kfunc has a reset requested
when it is detached. A kfunc the table does not know (a module's, named
``name [module]``) means every set, logged once. Module and livepatch
replacements are trusted native code: no kfunc table is
read for them, and the reset after them recovers what the function they
replaced can write (every set for a function the table does not know, a
module's replaceable).
``zapos_recover()``
rebuilds each reconstructible one, re-sorts each ``ZAPOS_ORDER_DERIVED``
one and purges each cache; protected structures need no action. Each
distinct function runs once per recovery, however many sets share it (one
rebuild of the run queues serves all of them, and is also their resort).
Recovery depends on tags and rebuild functions that a developer reviews
but the kernel does not verify, and does not undo decisions that took
effect while the policy ran (pages it chose to evict).

Recovery is *targeted*: a throw-out recovers only the sets above, and those
of every request coalesced with it. It recovers *every* declared set (every
rebuild, resort and purge function) only when it cannot tell: a function or
kfunc the reachability table does not know (a module's or a livepatch's
replaceable, any function without ``CONFIG_ZAPOS_REACH``), an arg-rewritable
named apart from its function, or no memory for the set mask. There is no
switch that forces a full recovery. The kernel log's ``oqueue: reset N
(...)`` line and oqueuefs ``reset`` (below) show what each reset did:
``sets=N`` and one ``recovered:`` line per set, with its time. A targeted
reset of sets that need no work takes microseconds; a full one rebuilds
every reconstructible set, the block layer's queue maps among them, which
freezes every request queue, and can take hundreds of milliseconds.

Reachability
------------

An eBPF policy may not replace a function that writes a protected
structure, directly or through any function it calls:
a replacement could skip the write. ``CONFIG_ZAPOS_REACH`` (GCC with
``-fcallgraph-info``, default y) decides this from the compiled kernel's
call graph. Every object is compiled with ``-fcallgraph-info`` (a ``.ci``
file next to each ``.o``); when vmlinux is linked, ``link-vmlinux.sh`` runs
``scripts/zapos/reach.py`` over the ``.ci`` files of the objects in
``vmlinux.a`` and ``KBUILD_VMLINUX_LIBS`` and over the sources, and links
the table it writes (``.tmp_zapos_reach.S``) into every link pass. The
table does not depend on addresses, so the kallsyms and BTF passes see the
same one; it is regenerated on every link, so a changed tag, call or
callee is in the next vmlinux, and so is a change to ``reach.py``,
``barriers.txt`` or ``indirect.txt`` (the link depends on them). No
checked-in table and no bootstrap build are
needed: the first build makes the ``.ci`` files before the link uses them.

For every function built into vmlinux the table holds its *region*, the
sets written by any function it can reach:

- A function writes set S if it is tagged ``ZAPOS_WRITES(S, fn)`` or
  ``ZAPOS_WRITES_INLINE(S, fn)``, or a writer was inlined into it, or it is
  the default ``oqueue_replaceable_<c>`` of a replaceable made in place
  from a tagged writer.
- A writer is inlined into a function if a call the function makes is
  located inside the writer's body, or if the function's body calls the
  writer by name and its node in the call graph has no edge to it (the
  call was inlined, or the writer has no out-of-line copy). The calls by
  name come from the sources, read as C: comments and strings are not
  calls, nor ``ops->fn()``, nor code in an ``#if``/``#ifdef`` branch the
  build's configuration (``include/config/auto.conf``) excludes; a macro
  calls what its body names. A function that inlined a writer, or a
  ``static inline`` function or macro that calls one, carries the
  writer's sets to the functions that inline it in turn, through any
  chain of inline functions. Where the node has the edge, the walk below
  follows it. ``reach.py --stats`` counts the calls of writers by name,
  those without an edge, and the functions that became writers.
- Code in ``drivers/``, ``sound/``, ``arch/``, ``crypto/`` and ``lib/`` is
  protected by default: a function defined there that calls a collection
  or allocator primitive (``list_add()``, ``rb_erase()``, ``xa_store()``,
  ``kmem_cache_alloc()``, ...) writes the pseudo-set ``default_<dir>``
  (declared in ``kernel/zapos/reach.c``, class protected). The
  data-structure libraries themselves (``lib/xarray.c``, ``lib/rbtree.c``,
  ...) are not: their writes belong to their callers.
- The walk does not enter the cut set, ``scripts/zapos/barriers.txt``:
  oqueue's instrumentation, RCU, printk, WARN and other reporting, slab and
  page allocation and freeing, wakeups and scheduling, sleeping for I/O
  (``io_schedule()`` and the block plug flush), timer arming and
  cancelling, signal delivery, lock waiter lists, deferred work. Skipping
  an allocation is not skipping the operation's write; without the cut
  most functions reach most writers through one hub. The cut serves the
  order rule (below) too, which judges direct influence: a set whose order
  the rewritten arguments or the action decide, not one that generic
  infrastructure on the way writes incidentally (the plug flush queues
  requests already submitted, in the block layer's order; the hrtimer
  tree is ordered by expiry; the OOM killer's ``SIGKILL`` queues no
  ``sigqueue`` entry). Each entry says why its effect is not part of the
  decision a replaceable function makes, and so is cut for both rules.
  Nor does the walk enter tracepoint probes or init code: ``__init`` and
  ``__exit`` functions, and ``__meminit`` ones in a configuration without
  ``CONFIG_MEMORY_HOTPLUG`` (which calls them at run time otherwise).
  Init code is never called after boot, so it is not in the table either:
  a replaceable or arg-rewritable defined in it (or made in place from
  it) is refused, which ``check-reach.py`` reports as ``is init code, not
  called after boot``.
- A call through a replaceable's static call (``__SCT__oqueue_replace_<c>``)
  is followed to the replaceable's default, which runs when no replacement is
  attached.
- Indirect calls, and static calls other than the oqueue and scheduler
  ones and the cut set, are followed where ``scripts/zapos/indirect.txt``
  resolves them: a call site and its targets, by name, or ``ops:<member>``
  for every function a ``.<member> = fn`` initialiser in the compiled
  sources names (resolution by type, as for the ``sched_class`` methods),
  or ``-``: reviewed, the call reaches no code that writes a ZAPOS set. A
  site is named ``<file>:<function>:<callee>``, the function whose body
  holds the call in the source and the called expression's tokens as
  written on the call's line (``kernel/sched/core.c:enqueue_task:->enqueue_task``,
  ``arch/x86/kernel/tsc.c:sched_clock_noinstr:static_call(pv_sched_clock``),
  which survives line moves; ``<file>:<line>`` and ``<file>:*`` (every
  call in the file) also work. ``reach.py`` warns at every link about an
  entry that matches no call. An indirect call at an ``OQUEUE_*()``,
  ``ZAPOS_REPLACE*()`` or ``ZAPOS_ARG_REWRITABLE_*()`` macro line or in an
  oqueue header calls a guard, observer or arg-rewriter, policy code, and
  is not followed.
- Every other indirect or static call is *unresolved*, and fails closed:
  what it calls could write anything, so the function making it writes
  the pseudo-set ``unresolved_indirect`` (declared in
  ``kernel/zapos/reach.c``, class protected, nothing to recover) and is
  marked ``indirect``. A replaceable whose region holds such a call is
  refused until the call is reviewed in ``indirect.txt``
  (``check-reach.py --why-refused`` lists the review queue).

- A replaceable of actions' applier, ``oqueue_apply_<c>()``, is always
  inline and has no node of its own in the call graph; the table makes one
  (named ``oqueue_apply_<c>``, from the applier's source: the writers it
  and the inline functions and macros it calls call, its compiled callees,
  and, for a call of a replaceable's body ``__oqueue_replaceable_body_<d>``,
  the default of ``<d>``), and gives the default ``oqueue_replaceable_<c>``
  an edge to it: the default's region holds what applying any action
  writes.

A function reaches a refused set if its region holds a
``ZAPOS_PROTECTED``/``ZAPOS_PROTECTED_VAR`` set, a set declared
``ZAPOS_ORDER_SEMANTICORDER`` (any class), a ``default_<dir>`` set,
``unresolved_indirect``, or a set that ``ZAPOS_WRITES`` names but nothing
declares. The default of a
replaceable of actions (``ZAPOS_REPLACEABLE_*_ACT``) never does: an eBPF
replacement returns only an action, and default code
(``oqueue_apply_<c>()``, outside the replaced function) applies it, so the
write cannot be skipped; its sets are still listed, for recovery. A
replaceable that returns a decision whose write its caller makes
(the decision/write split) does not reach the write either. Writing a
reconstructible set or a cache is allowed, unless it is SEMANTICORDER:
recovery rebuilds or purges it, and re-sorts it if it is DERIVED.

The order rule covers what a policy influences without replacing the
write. An eBPF arg-rewriter of ``<m>`` (every replaceable is an
arg-rewritable too) is refused if a function its rewritten arguments flow
into reaches a ``ZAPOS_ORDER_SEMANTICORDER`` set or an unresolved call
(which fails closed): the function made arg-rewritable (``<m>``, or the one
``ZAPOS_ARG_REWRITABLE_FN_AS()`` names) and, for a replaceable, its
default. So is an eBPF replacement of a replaceable of actions ``<c>`` whose
action's consumers, the default and its applier (the region of
``oqueue_replaceable_<c>``), reach one: the action chooses where an element
goes (head or tail). Protected, FREE and DERIVED sets do not refuse them:
the bodies still make the writes, and a policy may reorder a FREE or
DERIVED set (recovery re-sorts a DERIVED one). The analysis follows calls,
not data: a function that reaches such a set at all refuses, whether or not
the arguments decide its order. Reviewed exceptions go in
``scripts/zapos/order-allow.txt``, one ``rewrite <m> <set>`` or ``action
<c> <set>`` per line, empty unless reviewed; ``reach.py`` warns about a bad
line and the link depends on the file. The table holds the verdict for
every arg-rewritable and replaceable of actions built into vmlinux, with
the refused set and a shortest call path to its writer
(``reach.py --stats -v`` lists the refused ones, and
``scripts/zapos/check-reach.py --why-refused BUILD`` lists them with their
paths; the `Catalog of replaceables`_ gives each replaceable's). The
refused ones are typically functions whose regions do work that reaches
such a set: reclaim pruning the dentry tree, folio migration writing back
through NFS, block I/O submission, inode dirtying and eviction reaching
ext4's orphan list, the OOM notifiers' device I/O, load balancing and RT
preemption requeueing the real-time run queues. Which ones depend on the
configuration and the tree; ask the build, not this text.

``<linux/zapos_reach.h>``:

- ``zapos_fn_reaches_protected(fn)``: whether ``fn``'s region writes a
  refused set, protected or SEMANTICORDER (true for a function the table
  does not know);
- ``zapos_fn_reached_sets(fn, out, max)`` and
  ``zapos_replaceable_reached_sets(c, out, max)``: the sets (any class) the
  region writes, as ``struct zapos_set`` pointers, or ``-ENOENT`` if the
  table does not know the function (module code, or no table);
- ``zapos_replaceable_allowed(c, fn)``, called when a replacement attaches or
  joins a policy: ``-EPERM`` for an eBPF replacement of a replaceable whose
  default (``oqueue_replaceable_<c>``) reaches a refused set, logged as
  ``refused a replacement of <c>: it reaches <set>: <c's default> ->
  <callee> -> ... -> <writer>`` (a shortest such path, to a real set if
  there is one), where ``<set>`` reads ``protected set X``, ``protected
  SEMANTICORDER set X`` or ``SEMANTICORDER set X (cache)``; or, refused
  only because of an unresolved call, ``refused a replacement of <c>: it
  reaches an unresolved indirect call at <file>:<line> (review it in
  scripts/zapos/indirect.txt): <c's default> -> ... -> <caller>``. A
  replaceable whose default is not in the table at all is refused too
  (``refused a replacement of <c>: oqueue_replaceable_<c> is not in the
  reachability table``). For a replaceable of actions it applies the order
  rule instead: ``refused a replacement of <c>: its action reaches
  SEMANTICORDER set X (cache): oqueue_replaceable_<c> -> oqueue_apply_<c>
  -> <writer>``. Replacements in kernel or module text are trusted and not
  checked. A replaceable defined in a module is not in vmlinux's table;
  modules are trusted, and its author vets it with ``check-reach.py`` or
  ``check.py`` (below). Without ``CONFIG_ZAPOS_REACH`` nothing is known, and
  eBPF replacements and arg-rewriters are refused everywhere;
- ``zapos_arg_rewriter_allowed(m, fn)``, called when an arg-rewriter attaches
  or joins a policy: ``-EPERM`` for an eBPF arg-rewriter of ``<m>`` that the
  order rule refuses, logged as ``refused an arg-rewriter of <m>: it
  reaches SEMANTICORDER set X (cache): <function> -> ... -> <writer>`` (or
  ``reaches an unresolved indirect call at <file>:<line> ...``), or of an
  arg-rewritable built into vmlinux that the table has no record of. Kernel
  and module arg-rewriters, and arg-rewritables a module defines, are
  trusted;
- ``zapos_set_desc(set, buf, size)``: a set as these lines name it.

An arg-rewriter that the order rule allows changes a function's arguments,
and the function's own body, writes included, still runs. Warming up and
observing are never refused.

The kfuncs a program calls are checked too: a program of any type (a
replacement, a guard, an arg-rewriter or its guard, an observer, a
policy's guard or callback) may not call a kfunc whose region reaches a
protected or SEMANTICORDER set, since it would write, on the policy's
behalf, state no recovery restores, unless the kfunc is a side action its
subsystem trusts with that write, flagged ``KF_ZAPOS_TRUSTED`` in its
``BTF_ID_FLAGS()``
(``mm/oqueue_bpf.c``'s side actions, and ``bpf_oqueue_propose_ready()``,
``bpf_oqueue_detach_done()`` and ``bpf_oqueue_revoke_policy()``, which
write the policy machinery's own records). The map's ``validate()``
refuses it with ``-EPERM`` when it is attached, logged as ``oqueue:
refused BPF program <prog>: it calls kfunc <kfunc>, which writes protected
set <set> and is no trusted side action`` (``SEMANTICORDER set <set>
(cache)`` and the like for a set refused for its order; or ``which reaches an
unresolved indirect call at <file>:<line>``). That includes the default of a
replaceable, which its replacements and guards may call: a guard of a
replaceable whose default reaches a protected set may not call it (it would
make the default's writes again). A kfunc the table does not know (a
module's) is let through, as modules are trusted. Kfuncs that only read,
such as the weak observer and thread kfuncs (whose cursors and flags are
the maps' own memory, no ZAPOS set), have no sets: they are allowed
without a flag, and recovery has nothing to do for them.

debugfs ``zapos/reach`` answers a query: write a function name, read

::

  oqueue_replaceable_zapos_test_indirect protected
  sets: zapos_test_prot(P)
  witness: zapos_test_prot: oqueue_replaceable_zapos_test_indirect -> zapos_test_middle -> zapos_test_store
  rewrite zapos_test_indirect: allowed

(``protected``, ``allowed``, ``action`` or ``unknown``, and ``indirect`` if
its region has unresolved indirect or static calls; each set with its class,
``P``, ``R`` or ``C``, and its order unless it is FREE, ``D`` or ``S``:
``mm_lru(R,D)``, ``zapos_test_fifo(C,S)``; a witness of
``unresolved_indirect`` is followed by ``unresolved: <file>:<line>``, the
call it ends at; then the order rule's records for the name, or the
replaceable the default belongs to: ``rewrite <m>: allowed`` or ``rewrite
<m>: refused: SEMANTICORDER set X (cache): <path>``, and ``action <c>: ...``
for a replaceable of actions).

``scripts/zapos/check-reach.py [--patch P] -c REPLACEABLE -f FUNCTION
-r ARG_REWRITABLE [--why-refused] BUILD...`` gives the same verdicts (the
replacement's, with the order rule's on an arg-rewriter of it, and for
``-r`` the arg-rewriter's), the sets with their classes and orders and the
unresolved calls for functions the table does not cover, from the ``.ci``
files of a ``CONFIG_ZAPOS_REACH`` build (the kernel's and a module's build
directories). ``--why-refused`` lists every replaceable refused only
because of unreviewed calls, with their sites (the review queue), the
verdict counts over all replaceables without and with the fail-closed
rule, and the arg-rewritables the order rule refuses.
Livepatch authors run it through ``tools/oqueue/livepatch/check-patch.py
--reach BUILD``, which vets every replaceable a patch adds (``build.sh``
does so after ``klp-build`` when ``OQUEUE_CHECK_PATCH`` is set).
``scripts/zapos/test-reach.py`` tests the analysis on a toy tree it
compiles with ``-fcallgraph-info``, and ``tools/oqueue/vm-test/zapos-reach.sh``
(``CONFIG_ZAPOS_TEST``) attaches eBPF replacements to a direct and an indirect
writer and to a function calling through an unreviewed function pointer
(refused), a function that writes nothing, the same call reviewed in
``indirect.txt`` and a replaceable of actions (attached), and programs of
several types that call a test kfunc writing the protected set (refused)
or a trusted one (attached); for the order rule, a replacement of a writer
of a SEMANTICORDER cache, of a replaceable of actions whose applier writes
it, and arg-rewriters of that writer and of a function calling through an
unreviewed pointer (refused), and arg-rewriters of writers of a protected
FREE and of a DERIVED set (attached; the reset after the latter rebuilds
and re-sorts it), and that the self-check finds no error;
``tools/oqueue/vm-test/bpf.sh`` checks that an eBPF
replacement of ``folio_mark_accessed`` is refused and an observer of it
attaches.

Limits: names are merged (static functions of the same name, GCC clones),
which can only add sets. A writer is seen only if it is tagged, by
``ZAPOS_WRITES`` or ``ZAPOS_WRITES_INLINE``: a ``static inline`` function
that writes a set and carries no tag is not (``reach.py -v`` lists tagged
writers it could not locate). Calls by name are read without a full
preprocessor: a branch of an ``#if`` on anything but ``CONFIG_`` options
(``#ifndef set_ptes``) counts, so does a call the compiler removed as dead
code, and a function name defined in a header is matched in every file;
these can only add sets. A ``ZAPOS_WRITES_INLINE`` tag applies to every
definition of the name that the configuration keeps, stubs included.
An unresolved call fails closed, so a write behind it cannot let a
replacement through; but a site reviewed ``-`` in ``indirect.txt`` is
trusted as reviewed, and one resolved to listed targets is followed only
to them (targets a module registers at run time are not in vmlinux's
graph). A ``<file>:<function>:<callee>`` entry matches every call on a
line of that function holding those tokens, including a second call of
the same expression added later. The table costs about 20 bytes plus the
name per function, plus 8 bytes and the site string per function that
ends an ``unresolved_indirect`` witness path, plus 16 bytes, the name and,
if refused, the path string per arg-rewritable and replaceable of actions,
and ``reach.py`` takes about 15 seconds at each link.

Checking policies
~~~~~~~~~~~~~~~~~

``scripts/zapos/check.py`` vets policies out of the kernel, before they are
loaded, by the same rules and more, from a ``CONFIG_ZAPOS_REACH`` build::

  scripts/zapos/check.py [--reach BUILD]... [--srctree DIR] [--strict]
                        [--json] [--allow KFUNC]... [-j N]
                        [--why-refused] [--require-guards]
                        [--oqueuefs DIR] INPUT...

An INPUT is an eBPF object (``*.bpf.o``), a livepatch source patch
(``*.patch``), a module (``*.ko``, livepatches included) or a module's
source (``*.c``). For each it reports:

- eBPF objects: every OQueue struct_ops map (replacements, guards,
  arg-rewriters and their guards, observers, policies and policy guards),
  its programs, the policy it names, and for a replacement the verdict of
  its replaceable (``REFUSED`` with the set, its class and order and a call
  path, ``ALLOWED``, ``ACTION``; a replaceable of actions whose action
  reaches a SEMANTICORDER set is ``REFUSED``), for an arg-rewriter the
  order rule's (``REFUSED`` with the set and path, or ``ALLOWED``). Sets
  read ``name(class[,order])``, as in ``zapos/reach``. Every kfunc a program
  calls, through its subprograms too, is classified ``reads``,
  ``writes-recoverable`` (the reset recovers its sets), ``side-action``
  (writes a protected or SEMANTICORDER set, ``KF_ZAPOS_TRUSTED`` in the
  sources or ``--allow``), ``writes-protected`` (a warning, an error with
  ``--strict``: the kernel refuses the program), ``default`` or ``unknown``;
- patches: the replaceables and arg-rewritables the patch adds, with their
  verdicts over the patched code (the translation units it changes are
  compiled again from BUILD's ``.cmd`` files into a temporary directory),
  the kernel functions whose bodies it changes, which a livepatch replaces
  (a warning for a direct writer of a protected set), and ``check-patch.py``'s
  classification;
- modules and their sources: the replaceables and arg-rewritables a module
  defines, the ones it attaches replacements, guards and arg-rewriters to
  (``oqueue_attach_*()``, ``oqueue_policy_add*()``, or by name), and its
  observers; for a livepatch, the kernel functions it carries.

A replaceable or arg-rewritable that a module or livepatch adds is trusted
by the running kernel, which does not check eBPF replacements or
arg-rewriters of it; ``check.py`` does, by the kernel's rules, unresolved
calls failing closed included: one that reaches a protected or
SEMANTICORDER set is an error (marked when only unreviewed calls make it
so), as is one (a replaceable is an arg-rewritable too) whose arguments
reach a SEMANTICORDER set or an unresolved call, and an eBPF replacement or
arg-rewriter of it (given in the same run, it gets the patch's or module's
verdict). Replacements a module attaches are
trusted code and only noted. ``--why-refused`` adds the review queue and
the counts of ``check-reach.py --why-refused`` for BUILD (INPUT is then
optional). ``--require-guards`` reports what ``oqueue.guards_required=1``
would refuse, as warnings (errors with ``--strict``): a replacement whose
replaceable no decision or exit guard guards, and a policy no guard of its
name or of ``*`` guards. The guards are the inputs' (guard maps, and the
guards a module source attaches) and, with ``--oqueuefs DIR``, those the
running kernel's ``guards`` lists. The exit status is 1 if anything is an
error; ``--json`` prints the report as JSON (with ``review_queue``).
``scripts/zapos/test-check.py`` tests it on a toy kernel and toy policies.

The read-site rule and the registry
-----------------------------------

No policy-derived value is stored in kernel memory: a replaceable is called
where its value is used, once per operation, the result held on the stack,
and the kernel-owned field keeps the kernel's value, so a detach restores
kernel behaviour at once. Example: ``sched_task_slice`` is read in
``fair_req_slice()`` when a request's deadline is computed; ``se->slice``
stays the custom or base slice, so ``sched_getattr()`` and
``sched_rr_get_interval()`` never show a policy's slice.

Two exceptions are declared in a registry that the rebuild consults:

- ``ZAPOS_DERIVED(type, member, recompute)``: a kernel-computed cache of a
  decision-influenced value (``se->deadline``); ``recompute()`` recomputes
  every instance from kernel-owned inputs.
- ``ZAPOS_CONFIG(name, setter, rederive)``: a configuration value chosen once
  through ``setter`` (``zone_watermarks``); ``rederive()`` recomputes the
  kernel's value.

Modules and livepatches register runtime entries with
``zapos_derived_register()``/``zapos_config_register()`` (a livepatch from its
``pre_patch`` callback) and unregister them before their code goes
(``post_unpatch``, module exit). ``zapos_recompute_all()``,
``zapos_rederive_all()``, ``zapos_resort_all()`` and ``zapos_recover()`` call
their entries under the registry's mutex, so an unregistered entry is never called again. Livepatch
shadow variables are policy-private and need no entry.
``samples/zapos/zapos_livepatch.c`` shows the lifecycle.

Forced reset
------------

With ``CONFIG_OQUEUE_FORCED_RESET`` (default y with ``CONFIG_ZAPOS``), every
throw-out of a policy, or of a replacement of no policy, is followed by a reset
of the defaults' state: a guard's rejection (revoke), the operator's
``detach``, a detach request not acknowledged within 100 ms, an import that
fails after activation, the policy's links destroyed or its module
unloaded, a member removed from an active policy, and an old policy that
acknowledged a detach for a commit that then aborted. A committed
replacement is a handoff (export, then import), not a throw-out, and resets
nothing, unless the old policy was revoked for not acknowledging.

Order: the replacements are detached (static calls back to the defaults) and
the calls still in them waited for; the policy's ``export()`` runs; only
then is the reset requested, and it runs from a workqueue, never in the
caller. The reset:

1. ``zapos_recompute_all()``, ``zapos_rederive_all()``;
2. ``zapos_recover()`` of the ZAPOS sets the detached replaceables and
   arg-rewritable functions, and the kfuncs the thrown-out eBPF programs
   call, could have written (each throw-out notes them with
   ``oqueue_reset_note()`` and ``oqueue_reset_note_kfunc()`` before its
   request; the sets of coalesced requests are merged). Among them, by their rebuild and purge functions:

   - ``mm_lru`` (``mm_lru_rebuild()``), ``batch`` folios per hold of a
     ``lru_lock``: every folio through the default
     ``lruvec_del_folio``/``lruvec_add_folio`` bodies onto the list its
     flags name, each list until every folio it held has been rotated
     once. Skipped while a policy owns the lists (a replacement of
     ``lruvec_scan_list``) and under MGLRU;
   - the scheduler's run queues: every task through the class-change path;
   - ``mm_file_ra`` (``mm_file_ra_purge()``): every open file's readahead
     state.

Requests made while a reset runs make it run once more after, however
many: a reset is never nested and never runs concurrently with itself.
Attaching a replacement, activating, warming up, replacing and committing
wait for a queued or running reset and keep the next from starting until
they are done. Each reset logs one line, ``oqueue: reset N (why name, R
requests): ...``, with the time from the throw-out to the replacements being
quiesced, the queueing delay and every step's duration.

oqueuefs ``reset`` shows ``enabled``, ``batch``, ``state`` (idle, pending,
running), the counts ``requests``, ``covered`` (requests whose reset has
completed), ``runs``, ``coalesced``, ``lru_skipped`` and ``ignored`` (made
while disabled), the last reset's line (``sets``: how many it recovered),
and ``recovered:``, one line per set the last reset recovered: name, class,
``rebuild``/``purge`` and/or ``resort``, and the time (0 for a set whose
functions already ran for another). Writing ``enable 0|1`` or ``batch N``
sets them (root); nothing else is accepted. With ``enable 0``, throw-outs
still happen but reset nothing: they are counted in ``ignored``. A test
waits for a throw-out's reset by reading ``requests`` right after it and
waiting until ``covered`` reaches it.

Limits
------

Classes are declared, not derived. The read-site lint (a replaceable's result never stored
through a pointer or returned) is review only. Whole-function replacement
of a protected set (``OQUEUE_ACT_DONE`` from a module replacement) is allowed
only by the export/import contract, which is not enforced against tags.
Code that writes protected state directly (modules, livepatches) is
trusted.

Kfunc recovery covers the kfuncs a program calls, read from its
instructions after the verifier: a kfunc the verifier replaced with inline
instructions is not a call and is not seen (those write no ZAPOS set). A
kfunc's region is that of the function as compiled; writes inside inline
helpers it calls (folio flag operations) count only where tagged
(``bpf_oqueue_folio_*()`` write ``mm_folio_flags``, which is protected).
A module's kfunc, or one the table does not have, recovers every set.
Programs of no policy and no replaceable (BPF syscall programs calling
``bpf_oqueue_propose_ready()``) are not tracked; that kfunc writes only
protected state. A committed replacement resets nothing, so what the old
policy's kfuncs wrote is left to its ``export()``.

A candidate the kernel refuses (``OQUEUE_KREJECT``) is
counted in ``kernel_rejects`` and the default decides; refusals are not
strikes toward a revoke.

Samples and tools
=================

``samples/oqueue`` (``CONFIG_SAMPLE_OQUEUE``, modules only):

===========================  ==================================================
``oqueue_sample``            an OQueue made with ``oqueue_create()``, a
                             strongly observable function, an inline observer
                             of ``sched_wakeup``, and a replaceable
                             (``sample_period``) and a defined OQueue
                             (``sample_tick``) defined in a module
``oqueue_prefetch``          scheduler-aware replacement of ``ra_window``
``oqueue_prefetch_pace``     a policy of two replacements
                             (``get_init_ra_size``, ``get_next_ra_size``) and
                             inline, deferred and weak observers
``oqueue_passthrough``       attaches every replaceable's own default as its
                             replacement (``names=`` limits it), or a sleeping
                             replacement of ``ra_window`` (``ra_sleep_us=``)
``oqueue_perturb``           perturbs one replaceable's decisions (``name=``,
                             ``mode=scale|offset|const|flip``, ``prob=``), to
                             measure how much a decision matters
``oqueue_lru_identity``      the two-list LRU on lists of its own: a policy
                             whose ``import()``/``export()`` move the folios
``oqueue_lru_s3fifo``        S3-FIFO page reclaim
``oqueue_observe_modes``     native inline/deferred observer regression
``oqueue_sched_policy``      replacement and decision guard of
                             ``sched_pick_fair_task``
``oqueue_arg_rewriter``      an arg-rewritable function, its arg-rewriters and
                             their guard
``oqueue_guard_watchdog``    a module guard of a policy name
``oqueue_transition``        two policies of ``ra_window``, one of which can
                             hold a call (``hold``) or never acknowledge a
                             detach (``old_detach=2``), to test the 100 ms
                             budget of a commit
``oqueue_app_signal``        application intent as an OQueue: threads write
                             their phase, latency objective and a lease to
                             ``/dev/oqueue_app_signal``, produced into the
                             ``app_signal`` defined OQueue
===========================  ==================================================

``samples/zapos`` (``CONFIG_SAMPLE_ZAPOS``): ``zapos_test``, the replacements
``tools/oqueue/vm-test/zapos.sh`` loads, and ``zapos_livepatch``, a livepatch
that registers a ``ZAPOS_DERIVED`` entry. ``CONFIG_ZAPOS_TEST`` builds the
test replaceables and kfuncs of ``kernel/zapos/test_replaceable.c``.

Tools:

- ``tools/oqueue/oqcat``: prints a stream of oqueuefs as JSON lines;
  ``tools/oqueue/app-signal-demo``: writes records to
  ``/dev/oqueue_app_signal`` (``oqueue_app_signal``), including ones it
  must refuse;
- ``tools/oqueue/bpf``: eBPF examples (replacements, observers, policies,
  guards, among them ``exit_guard.bpf.c``, an exit guard of
  ``lru_candidates``, and ``pguard.bpf.c``'s guards of a policy name and of
  ``*``, arg-rewriters, weak observers and threads, reclaim policies
  (``lfu``, ``lfu_ghost``, ``s3fifo``, ``mru``), scheduler policies after
  scx_simple (``sched_vtime``, ``sched_idle``, ``sched_nopreempt``,
  ``sched_slice``), an OOM victim policy (``oom_protect``), programs the
  kernel must refuse; ``app_trace`` joins ``app_signal`` with scheduler
  events and ``app_quiet`` adds a proactive compaction gate), ``oqbpf``
  (load and attach struct_ops objects, replace one object's maps with
  another's with ``-s``);
- ``tools/oqueue/livepatch``: ``build.sh`` and ``check-patch.py`` (see
  "Replaceable functions added by livepatch"), ``ra-max.patch`` and
  ``decision-split/``;
- ``scripts/zapos``: the reachability analysis and the checkers (see
  ``scripts/zapos/README``).

Testing
=======

``tools/oqueue/vm-test/run.sh <kernel tree> [<test>]`` boots the tree's
bzImage in QEMU/KVM with a busybox initramfs and a scratch virtio disk, and
runs one test script of that directory as ``/init`` (``basic.sh`` by
default); the VM powers off when it is done. It needs a static busybox and
builds ``tools/oqueue`` (``oqcat``); build ``tools/oqueue/bpf`` and the
samples first for the tests that use them. ``SMP``, ``CPU``, ``MEMORY``,
``APPEND`` (kernel command line), ``DISK_MB`` and ``TIMEOUT`` adjust the
VM.

==========================  ===================================================
``basic.sh``                oqueuefs and function OQueues
``stress.sh``               producers on every CPU, observer churn,
                            revocation, IRQ contexts
``modules.sh``              OQueues, a strongly observable function, a
                            replaceable and a defined OQueue in a module,
                            unloading while observed
``events.sh``               defined OQueues, inline observers and the
                            prefetch replacement
``observers.sh``            native inline/deferred callbacks
                            (``oqueue_observe_modes``) and ordinary/sleepable
                            BPF observers
``replaceables.sh``         every replaceable on its replaced path under
                            writeback, reclaim, compaction and readahead; a
                            sleeping replacement unloaded
``arg_rewriters.sh``        BPF and module arg-rewriters, their guard, the
                            verifier's refusal, arg-rewriters in policies
``guards.sh``               BPF and module guards of policies, and observers
                            of policies
``fn_guards.sh``            exit guards of a void replaceable, several guards
                            of a function, a guard replaced through its link,
                            the ``guards`` coverage lines, a guard of ``*``
                            and ``oqueue.guards_required``
``weak_bpf.sh``             BPF weak observers and threads: warming up on
                            them, waiting, the CPU budget, stopping, a
                            handle read by other attachments, guard threads
``bpf.sh``                  BPF replacements and observers, replacing through
                            a link, refusals (``folio_mark_accessed``), the
                            detach protocol and the 100 ms budget of detaches
                            and commits (``oqueue_transition``)
``sched-policy.sh``         ``oqueue_sched_policy`` and its decision guard
                            (``SMP=1 APPEND=schedstats=enable``)
``lru-upgrade.sh``          replacing the LRU at runtime: lru_identity,
                            S3-FIFO (module and BPF, cold and warming up), MRU
                            and LFU in BPF
``livepatch.sh``            livepatches alongside function OQueues
``livepatch-bpf.sh``        a BPF replacement of a replaceable a livepatch adds
                            (``ra-max.patch``)
``zapos.sh``                ZAPOS tags: listings and boot check, registry, the
                            reset recovering ``mm_lru``, the read-site slice
                            (``CONFIG_OQUEUE_RESET_TEST``)
``zapos-reach.sh``          the reachability table and attach-time refusals
                            (``CONFIG_ZAPOS_REACH``, ``CONFIG_ZAPOS_TEST``)
``zapos-reset.sh``          the forced reset after each kind of throw-out,
                            with userspace-visible state checked
``evolution.sh``            the evolution-style experiment of
                            :doc:`oqueue-evolution` with short windows
                            (``tools/oqueue/evolution``)
``shell.sh``                interactive shell
==========================  ===================================================

``pi_contend.c`` (PI futex contention) and ``zapos-slice.c`` (slices and
deadlines for ``zapos.sh`` and ``zapos-reset.sh``) are helpers the tests run.
``scripts/zapos/test-reach.py`` and ``scripts/zapos/test-check.py`` test the
reachability analysis and ``check.py`` on the host.

Catalog of replaceables
=======================

Every replaceable function of the tree, with the file that defines it,
its kind (*decision*: returns a value, which decision guards check;
*void*: decides by what it writes, checked by exit guards; *action*: a
replaceable of actions, see `Actions`_), what the comment at its definition
says it decides, and the context, locks and units that comment states ("-"
where it states none: read the source). Every replaceable is also
arg-rewritable.

The two verdict columns are the reachability rule's on an eBPF replacement
(``allowed``; ``refused`` with the set it reaches, see `Reachability`_,
where ``unresolved_indirect`` means only an unreviewed indirect call
refuses it and ``init_text`` that it is init code, never called after
boot; ``action``: the kernel applies the action an eBPF replacement
returns) and the order rule's on an eBPF arg-rewriter. They are as of this
tree, from an x86-64 development configuration with
``kernel/configs/oqueue.config`` merged, ``CONFIG_ZAPOS_REACH``, and
``CONFIG_MEMCG``, ``MEMCG_V1``, ``ZSWAP``, ``KSM``, ``LRU_GEN``,
``SHUFFLE_PAGE_ALLOCATOR``, ``EXT2_FS``, ``EXT4_FS``, ``SCHED_CORE`` and
``MEMORY_FAILURE``; "not in this build" marks code that configuration
leaves out. Verdicts follow the call graph, so they change with the tree
and the configuration: for your
kernel, ask ``scripts/zapos/check-reach.py -c NAME BUILD`` (``--why-refused``
for the counts and the review queue), ``check.py``, or the running
kernel's debugfs ``zapos/reach``. Module replacements are trusted and not
checked. Regenerate this section with ``scripts/zapos/catalog.py --update
Documentation/trace/oqueue.rst BUILD``.

.. catalog-begin

.. Generated by scripts/zapos/catalog.py; do not edit by hand.

.. csv-table::
   :header: "Name", "File", "Kind", "eBPF replacement", "eBPF arg-rewriter", "Purpose", "Context and units"
   :widths: 14 14 6 12 10 26 18

   "``calculate_percentile``", "``block/kyber-iosched.c``", "decision", "allowed", "allowed", "Called from kyber's timer, in softirq context, so replacements must not sleep.", "-"
   "``raid1_read_select``", "``drivers/md/raid1-policy.c``", "decision", "allowed", "allowed", "---- The read choice ----", "-"
   "``d_keep_negative``", "``fs/dcache.c``", "decision", "allowed", "allowed", "Whether d_delete() should leave the dentry of a just-unlinked file in the cache as a negative dentry (true) or drop it (false).", "Called with the dentry's and its inode's locks held; replacements must not sleep."
   "``ext2_new_blocks``", "``fs/ext2/balloc.c``", "decision", "refused: vfs_inode_state", "refused: blk_bio_list", "Where an ext2 file's new blocks go (goal, reservation use, group search).", "Called in process context: replacements may sleep, and must charge quota and update the bitmaps and counters as the default does, or fall through to it, possibly with another ``goal`` or ``flags``."
   "``ext2_rsv_window_size``", "``fs/ext2/balloc.c``", "decision", "allowed", "allowed", "The size of the next reservation window of a file whose window is being replaced; by default twice the current goal size when more than ...", "Called in process context, before the reservation lock is taken: replacements may sleep. The result is clamped to [1, EXT2_MAX_RESERVE_BLOCKS]."
   "``find_next_usable_block``", "``fs/ext2/balloc.c``", "decision", "allowed", "allowed", "Which free block, group relative, within [``start``, ``maxblocks``) to allocate from, or a negative value if there is none.", "-"
   "``ext2_find_group_orlov``", "``fs/ext2/ialloc.c``", "decision", "allowed", "allowed", "The block group of a new ext2 directory, or -1 for none.", "Called in process context: replacements may sleep, and must return -1 or a group below the group count."
   "``ext2_find_group_other``", "``fs/ext2/ialloc.c``", "decision", "allowed", "allowed", "The group a new non-directory inode starts searching from, or -1 if none has a free inode.", "Called in process context without locks: replacements may sleep, and must return a group below EXT2_SB(sb)->s_groups_count, or -1."
   "``ext4_flex_dirs_apart``", "``fs/ext4/balloc.c``", "decision", "allowed", "allowed", "Whether the first block group of each flex group of ``flex_size`` groups is kept for directories and special files, with regular files' blocks ...", "Called in process context, sometimes under a group lock: replacements must not sleep."
   "``ext4_inode_to_goal_block``", "``fs/ext4/balloc.c``", "decision", "allowed", "allowed", "Called while mapping blocks, in process context, so replacements may sleep.", "-"
   "``ext4_find_group_orlov``", "``fs/ext4/ialloc.c``", "decision", "allowed", "allowed", "Orlov's allocator for directories.", "-"
   "``ext4_find_group_other``", "``fs/ext4/ialloc.c``", "decision", "allowed", "allowed", "-", "-"
   "``ext4_new_inode_group``", "``fs/ext4/ialloc.c``", "decision", "allowed", "allowed", "The block group, and the inode within it to start from, of a new inode: by default the inode ``goal`` (or the s_inode_goal mount option) if ...", "Called in process context, before the inode bitmaps are locked: replacements may sleep, and must return a group below the group count."
   "``ext4_mb_goal_group``", "``fs/ext4/mballoc.c``", "decision", "allowed", "allowed", "The group the regular allocator takes as its goal, ``ac``'s goal group by default; a replacement's group, if below the filesystem's group ...", "Called in process context without group locks: replacements must not sleep."
   "``ext4_mb_measure_extent``", "``fs/ext4/mballoc.c``", "void", "refused: fs_ext4_mb_prealloc", "allowed", "Replaceable, producing each new best extent as the ext4_mb_best_extent defined OQueue.", "Called with the group locked: replacements must not sleep."
   "``ext4_mb_regular_allocator``", "``fs/ext4/mballoc.c``", "decision", "refused: mm_folio_meta", "refused: blk_bio_list", "The regular block allocator, which chooses the group and extent for ``ac`` after preallocations missed.", "Called in process context without group locks: replacements may sleep."
   "``ext4_link_max``", "``fs/ext4/namei.c``", "decision", "allowed", "allowed", "The link count at which ext4 stops adding links to ``inode``, or, for a directory with dir_nlink and an htree index, above which it stops ...", "Called in process context with the inode locked: replacements may sleep."
   "``ext4_li_start_delay``", "``fs/ext4/super.c``", "decision", "allowed", "allowed", "How long (in jiffies) the lazy-init thread waits before it first works on ``sb``'s request, or resumes it after a pass that made no progress; ...", "Called with ext4_li_mtx or the lazy-init list mutex held, in process context: replacements may sleep, but hold up every filesystem's lazy init."
   "``ext4_mb_linear_scan_threshold``", "``fs/ext4/super.c``", "decision", "allowed", "allowed", "The number of block groups from which a filesystem mounted without mb_optimize_scan= uses the optimized (list-based) group scan instead of ...", "Called once per mount, in process context: replacements may sleep."
   "``thp_vma_suitable_order``", "``include/linux/huge_mm.h``", "decision", "allowed", "allowed", "Do the below checks: - For file vma, check if the linear page offset of vma is order-aligned within the file.", "Replaceable (also through thp_vma_suitable_orders()): called on THP faults, by khugepaged and from rmap walks under the page table lock, so replacements must not sleep."
   "``lruvec_add_folio``", "``include/linux/mm_inline.h``", "action", "action", "allowed", "Add ``folio`` to its list in ``lruvec``, at the head (see above).", "-"
   "``lruvec_add_folio_tail``", "``include/linux/mm_inline.h``", "action", "action", "allowed", "Add ``folio`` to its list in ``lruvec``, at the tail (see above).", "-"
   "``lruvec_del_folio``", "``include/linux/mm_inline.h``", "action", "action", "allowed", "Take ``folio`` off its list in ``lruvec`` (see above).", "-"
   "``prio_less``", "``kernel/sched/core.c``", "decision", "allowed", "allowed", "The order of tasks of different classes and priorities in core scheduling (higher class, then lower prio value, then earlier deadline, then ...", "Called with the core's rq lock held: replacements must not sleep, and must be a strict weak order, or sched_core_find() misses tasks."
   "``sched_core_less``", "``kernel/sched/core.c``", "decision", "allowed", "allowed", "The order of the core-scheduling rb-tree, by cookie, then by priority.", "Called with the core's rq lock held: replacements must not sleep, and must be a strict weak order consistent with rb_sched_core_cmp() on cookies, or sched_core_find() misses tasks."
   "``wakeup_preempt``", "``kernel/sched/core.c``", "void", "refused: sched_rt_active", "refused: sched_rt_active", "Whether a waking task preempts the running one across scheduling classes (by default, a task of a higher class always does, and the same ...", "Called with the runqueue lock held: replacements must not sleep."
   "``sugov_iowait_apply``", "``kernel/sched/cpufreq_schedutil.c``", "decision", "allowed", "allowed", "sugov_iowait_apply() - Apply the IO boost to a CPU.", "Replaceable, in the same context as sugov_iowait_boost()."
   "``sugov_iowait_boost``", "``kernel/sched/cpufreq_schedutil.c``", "void", "allowed", "allowed", "sugov_iowait_boost() - Updates the IO boost status of a CPU.", "Called from scheduler utilization updates, with the runqueue locked and interrupts disabled: replacements must not sleep."
   "``check_preempt_equal_dl``", "``kernel/sched/deadline.c``", "void", "allowed", "allowed", "Replaceable, producing the preempt_equal defined OQueue when it reschedules.", "Called with ``rq`` locked and interrupts disabled: replacements must not sleep."
   "``pick_next_dl_entity``", "``kernel/sched/deadline.c``", "decision", "allowed", "allowed", "Called with the runqueue locked and interrupts disabled.", "A replacement must return an entity queued on ``dl_rq``, or NULL only if it is empty, and must not sleep or take runqueue locks."
   "``pick_task_dl``", "``kernel/sched/deadline.c``", "decision", "refused: sched_dl_nr", "allowed", "The -deadline task this runqueue runs next, or NULL to let lower classes run.", "Called from __schedule() with the runqueue lock held: replacements must not sleep, and must return a queued -deadline task of ``rq`` or NULL."
   "``wakeup_preempt_dl``", "``kernel/sched/deadline.c``", "void", "allowed", "allowed", "Whether a waking -deadline task preempts the running one (earlier absolute deadline preempts by default; on a tie it may push the current ...", "Called with the runqueue lock held: replacements must not sleep."
   "``can_migrate_task``", "``kernel/sched/fair.c``", "decision", "allowed", "allowed", "Called by load balancing with both runqueues locked and interrupts disabled, so replacements must not sleep or take runqueue locks.", "-"
   "``pick_next_task_fair``", "``kernel/sched/fair.c``", "decision", "refused: sched_cfs_nr", "refused: sched_rt_active", "Called with rq locked and interrupts disabled.", "-"
   "``sched_pick_fair_task``", "``kernel/sched/fair.c``", "decision", "allowed", "allowed", "The task the fair class runs next, as an index into ``candidates`` (0, the default, is Linux's EEVDF choice); an index out of range falls back ...", "Runs with the runqueue lock held: the replacement must not sleep."
   "``sched_select_cpu``", "``kernel/sched/fair.c``", "decision", "allowed", "allowed", "Where a waking or forking task goes: a CPU in ``p``'s affinity mask, or a negative number for Linux's own choice.", "Runs with ``p``'s pi_lock held and interrupts off: the replacement must not sleep."
   "``sched_task_slice``", "``kernel/sched/fair.c``", "decision", "allowed", "allowed", "The time slice (ns) a task asks for each time its slice is renewed: ``dflt`` is Linux's (the base slice) for a task that did not set its own.", "Runs with the runqueue lock held: the replacement must not sleep. The kernel clamps the answer to 100 us .. 100 ms."
   "``sched_wakeup_may_preempt``", "``kernel/sched/fair.c``", "decision", "allowed", "allowed", "Whether a task that has just woken (or been enqueued) on a CPU may preempt the one running there: 0 to let ``curr`` run on, non-zero for ...", "The policy cannot force a preemption. Runs with the runqueue lock held: the replacement must not sleep."
   "``should_numa_migrate_memory``", "``kernel/sched/fair.c``", "decision", "refused: mm_vmstat", "allowed", "Whether a NUMA hinting fault migrates ``folio`` to the node of the CPU that touched it.", "Called under the page table lock; replacements must not sleep."
   "``check_preempt_equal_prio``", "``kernel/sched/rt.c``", "void", "refused: sched_rt_active", "refused: sched_rt_active", "Replaceable, producing the preempt_equal defined OQueue when it reschedules.", "Called with ``rq`` locked and interrupts disabled: replacements must not sleep."
   "``find_lowest_rq``", "``kernel/sched/rt.c``", "decision", "allowed", "allowed", "The CPU an RT task is pushed or woken to, the one running the lowest-priority task by default, or -1 for none.", "Called with preemption off and runqueue or pi locks held: replacements must not sleep, and must return -1 or a CPU in ``task``'s affinity mask."
   "``pick_task_rt``", "``kernel/sched/rt.c``", "decision", "allowed", "allowed", "The RT task this runqueue runs next, or NULL to let lower classes run, as RT throttling does.", "Called from __schedule() with the runqueue lock held: replacements must not sleep, and must return a queued RT task of ``rq`` or NULL."
   "``select_task_rq_rt``", "``kernel/sched/rt.c``", "decision", "allowed", "allowed", "The CPU an RT task wakes or forks onto.", "Called with p->pi_lock held, from atomic context: replacements must not sleep, and must return a CPU; select_task_rq() falls back if it is not allowed."
   "``wakeup_preempt_rt``", "``kernel/sched/rt.c``", "void", "refused: sched_rt_active", "refused: sched_rt_active", "Whether a waking RT task preempts the running one (higher priority preempts by default; on equal priority it may push the current task ...", "Called with the runqueue lock held: replacements must not sleep."
   "``compact_finished``", "``mm/compaction.c``", "decision", "allowed", "allowed", "Called by compaction once per migrated batch, without locks; replacements should not sleep.", "-"
   "``compact_isolate_batch``", "``mm/compaction.c``", "decision", "allowed", "allowed", "How many base pages compaction (and alloc_contig_range()) isolates before it stops scanning and migrates them; by default ...", "Called once per pageblock scan, in process context without locks: replacements may sleep. The scan's lock-break, search-stride and fast-search intervals stay COMPACT_CLUSTER_MAX."
   "``compact_migrate_mode``", "``mm/compaction.c``", "decision", "allowed", "allowed", "The migrate_mode compaction moves pages with, chosen when it starts.", "MIGRATE_ASYNC gives up on contention and on pages that need writeback or locks; MIGRATE_SYNC_LIGHT waits for locks but not writeback;"
   "``compaction_deferred``", "``mm/compaction.c``", "decision", "allowed", "allowed", "Returns true if compaction should be skipped this time", "-"
   "``compaction_restarting``", "``mm/compaction.c``", "decision", "allowed", "allowed", "Called by compaction without locks; replacements should not sleep.", "-"
   "``compaction_suitable``", "``mm/compaction.c``", "decision", "allowed", "allowed", "Called by direct compaction, kcompactd and reclaim, without locks; replacements should not sleep.", "-"
   "``compaction_too_many_isolated``", "``mm/compaction.c``", "decision", "allowed", "allowed", "Similar to reclaim, but different enough that they don't share logic", "-"
   "``fragmentation_score_node``", "``mm/compaction.c``", "decision", "allowed", "allowed", "Called by kcompactd for proactive compaction; replacements may sleep.", "-"
   "``fragmentation_score_wmark``", "``mm/compaction.c``", "decision", "allowed", "allowed", "-", "-"
   "``freelist_scan_limit``", "``mm/compaction.c``", "decision", "allowed", "allowed", "How many free-list entries compaction's fast searches for a migration source or target scan before falling back to the linear scanners; by ...", "Called by compaction before it takes the zone lock for the search, which the limit bounds: replacements may not sleep (compaction may be async). Any value is safe; larger ones hold the zone lock longer."
   "``kcompactd_do_work``", "``mm/compaction.c``", "void", "refused: mm_folio_meta", "refused: net_rpc_xprt", "Kcompactd's compaction of ``pgdat`` after a wakeup for an allocation of pgdat->kcompactd_max_order (from wakeup_kcompactd()).", "Called from kcompactd without locks, inside a PSI memstall: replacements may sleep."
   "``kcompactd_node_suitable``", "``mm/compaction.c``", "decision", "allowed", "allowed", "-", "-"
   "``kcompactd_proactive_interval``", "``mm/compaction.c``", "decision", "allowed", "allowed", "How long kcompactd sleeps between proactive compaction checks of ``pgdat``, in jiffies, when nothing wakes it; by default ...", "Called from kcompactd without locks: replacements may sleep."
   "``should_proactive_compact_node``", "``mm/compaction.c``", "decision", "allowed", "allowed", "-", "-"
   "``suitable_migration_source``", "``mm/compaction.c``", "decision", "allowed", "allowed", "Scan block by block.", "-"
   "``suitable_migration_target``", "``mm/compaction.c``", "decision", "allowed", "allowed", "Returns true if the page is within a block suitable for migration to", "-"
   "``mmap_lotsamiss``", "``mm/filemap.c``", "decision", "allowed", "allowed", "After how many more page-cache misses than hits on a file's mmap faults sync readahead around the fault is given up; by default ...", "Called from the fault with the mmap or VMA lock held: replacements must not sleep."
   "``mmap_sync_ra_mode``", "``mm/filemap.c``", "decision", "allowed", "allowed", "How a page fault on a file mapping that missed the page cache reads ahead.", "Called from the fault with the mmap or VMA lock held: replacements must not sleep, and must return an enum mmap_ra_mode; any is safe."
   "``shrink_readahead_size_eio``", "``mm/filemap.c``", "void", "allowed", "allowed", "CD/DVDs are error prone.", "-"
   "``__thp_vma_allowable_orders``", "``mm/huge_memory.c``", "decision", "allowed", "allowed", "Which of ``orders`` THP may use for ``vma``, for a fault, khugepaged, a forced collapse or smaps reporting (``type``).", "Called with the mmap or VMA lock held, sometimes in atomic context: replacements must not sleep."
   "``can_split_folio``", "``mm/huge_memory.c``", "decision", "allowed", "allowed", "Whether splitting ``folio`` is worth trying, given that the caller holds ``caller_pins`` references to it.", "Called with ``folio`` locked or its page table locked, from splits and the deferred-split shrinker: replacements must not sleep."
   "``do_huge_pmd_numa_page``", "``mm/huge_memory.c``", "decision", "refused: mm_isolated", "refused: net_rpc_xprt", "A replacement handles the whole hinting fault (migrate the THP or not, restore the PMD, account it with task_numa_fault()); the target node ...", "Called from the fault path with the mmap or VMA lock held and no spinlock: replacements may sleep."
   "``do_huge_pmd_wp_page``", "``mm/huge_memory.c``", "decision", "refused: mm_folio_meta", "refused: fs_ext4_orphan_list", "The write (or unshare) fault on a THP PMD mapping: reuse the folio, or fall back by splitting the PMD and let the PTE fault copy.", "Called from the fault path with the mmap or VMA lock held and no spinlock: replacements may sleep."
   "``hpage_collapse_find_target_node``", "``mm/khugepaged.c``", "decision", "allowed", "allowed", "The node to allocate a collapsed huge page on.", "Called by khugepaged or MADV_COLLAPSE without locks; a replacement may sleep."
   "``hpage_collapse_scan_abort``", "``mm/khugepaged.c``", "decision", "allowed", "allowed", "Whether to stop a collapse because its pages are spread over nodes too far from ``nid``.", "Called while scanning page tables or the page cache, with the PTE lock or RCU held: replacements must not sleep."
   "``hpage_collapse_scan_file``", "``mm/khugepaged.c``", "decision", "refused: mm_folio_meta", "refused: vfs_binfmt_misc", "Scan a huge-page-sized range of a file's page cache and collapse it if it qualifies.", "Called without mmap_lock; replacements may sleep, and may decline the range by returning a failure, or fall through."
   "``hpage_collapse_scan_pmd``", "``mm/khugepaged.c``", "decision", "refused: mm_folio_meta", "refused: blk_bio_list", "Scan the PTEs of an anonymous huge-page-sized range and collapse them if they qualify.", "Called with mmap_lock held for reading, \*mmap_locked true; the default drops it to collapse and clears it. Replacements may sleep, and may decline the range by returning a failure without touching the lock, or fall through."
   "``set_recommended_min_free_kbytes``", "``mm/khugepaged.c``", "void", "allowed", "allowed", "The min_free_kbytes that THP recommends (raising it to keep pageblocks free for huge pages, capped at 5% of lowmem) and the watermark ...", "Called under khugepaged_mutex when THP is (re)enabled or memory is hot(un)plugged: replacements may sleep, and must finish with setup_per_zone_wmarks()."
   "``scan_get_next_rmap_item``", "``mm/ksm.c``", "decision", "refused: mm_folio_meta", "refused: fs_ext4_orphan_list", "The next rmap item for ksm_do_scan() to compare and merge, with the page it maps pinned in \*``page``, or NULL to end the batch.", "Called from ksmd in process context, with no lock held: replacements may sleep."
   "``mem_cgroup_hierarchy_read``", "``mm/memcontrol-v1.c``", "decision", "allowed", "allowed", "Replaceables: the value reported by, and the handling of a write to, cgroup v1 memory.use_hierarchy (default: always 1; only 1 is accepted).", "Called from cgroupfs in process context: replacements may sleep."
   "``mem_cgroup_hierarchy_write``", "``mm/memcontrol-v1.c``", "decision", "allowed", "allowed", "-", "-"
   "``mem_cgroup_move_charge_read``", "``mm/memcontrol-v1.c``", "decision", "allowed", "allowed", "Replaceables: the value reported by, and the handling of a write to, memory.move_charge_at_immigrate (default: 0; only 0 is accepted).", "Called from cgroupfs in process context: replacements may sleep."
   "``mem_cgroup_move_charge_write``", "``mm/memcontrol-v1.c``", "decision", "allowed", "allowed", "-", "-"
   "``soft_limit_excess``", "``mm/memcontrol-v1.c``", "decision", "allowed", "allowed", "By how many pages a v1 memcg exceeds its soft limit; zero means it is not in the soft-limit reclaim tree, and a larger value makes ...", "Called from charge-event handling and soft-limit reclaim, in some places under the soft-limit tree's spinlock: replacements must not sleep."
   "``calculate_high_delay``", "``mm/memcontrol.c``", "decision", "allowed", "allowed", "Get the number of jiffies that we should penalise a mischievous cgroup which is exceeding its memory.high by checking both it and its ...", "-"
   "``mem_cgroup_can_attach``", "``mm/memcontrol.c``", "decision", "allowed", "allowed", "Replaceables: the task-migration boundary of cgroup v1 charge moving (memory.move_charge_at_immigrate). can_attach may precharge the ...", "Called from cgroup migration in process context with cgroup_mutex and the threadgroup rwsem held."
   "``mem_cgroup_cancel_attach``", "``mm/memcontrol.c``", "void", "allowed", "allowed", "-", "-"
   "``mem_cgroup_counters_hierarchical``", "``mm/memcontrol.c``", "decision", "allowed", "allowed", "Whether a new child of ``parent`` charges its page counters (memory, swap, kmem, tcpmem) hierarchically into ``parent``'s (default) or starts ...", "Called from css allocation in process context: replacements may sleep."
   "``mem_cgroup_move_charge``", "``mm/memcontrol.c``", "void", "allowed", "allowed", "-", "-"
   "``obj_cgroup_may_zswap``", "``mm/memcontrol.c``", "decision", "refused: mm_memcg_stats", "allowed", "Whether zswap may store a page charged to ``objcg`` (default: zswap.max of every ancestor not yet reached, after flushing stats).", "Called from zswap_store() in process context with the folio locked: replacements may sleep."
   "``hwpoison_user_mappings``", "``mm/memory-failure.c``", "decision", "refused: mm_cpu_fbatches", "refused: kernel_sigqueue", "How the user mappings of a poisoned ``folio`` are torn down (unmap, SIGBUS/kill policy).", "Called from memory_failure() and soft_offline paths with the folio locked; replacements may sleep."
   "``establish_demotion_targets``", "``mm/memory-tiers.c``", "void", "allowed", "allowed", "The whole recomputation of the demotion targets of every memory node, from the memory tiers; a replacement may recompute them itself ...", "Called in process context with memory_tier_lock held: replacements may sleep."
   "``node_is_toptier``", "``mm/memory-tiers.c``", "decision", "allowed", "allowed", "Whether ``node`` is in the top memory tier, for NUMA balancing and demotion.", "Replacements must not sleep."
   "``vm_mixed_ok``", "``mm/memory.c``", "decision", "allowed", "allowed", "Whether ``pfn`` may be inserted into ``vma``.", "Called by drivers' fault handlers; replacements must not sleep."
   "``vma_needs_copy``", "``mm/memory.c``", "decision", "allowed", "allowed", "Called from fork (copy_page_range()) with both mmap locks held for write; replacements may sleep.", "-"
   "``mpol_misplaced``", "``mm/mempolicy.c``", "decision", "refused: mm_vmstat", "allowed", "Called on NUMA hinting faults with the page table lock held; replacements must not sleep.", "-"
   "``migrate_async_retries``", "``mm/migrate.c``", "decision", "allowed", "allowed", "How many of the migrate_pages_retries() passes of a synchronous migrate_pages() batch are first made in MIGRATE_ASYNC mode before the ...", "Called in process context without locks: replacements may sleep."
   "``migrate_balanced_pgdat``", "``mm/migrate.c``", "decision", "allowed", "allowed", "Called on NUMA hinting faults; replacements must not sleep.", "-"
   "``migrate_batch_pages``", "``mm/migrate.c``", "decision", "allowed", "allowed", "How many pages migrate_pages() gathers into one batch before it migrates them (unmap, move and finish as a unit); by default ...", "Called once per batch in process context without locks: replacements may sleep."
   "``migrate_pages_retries``", "``mm/migrate.c``", "decision", "allowed", "allowed", "How many passes migrate_pages() makes over the folios it could not migrate yet before giving up (hugetlb folios, batches migrated in ...", "Called in process context without locks: replacements may sleep."
   "``migrate_sync_retries``", "``mm/migrate.c``", "decision", "allowed", "allowed", "How many passes synchronous migration makes over ``folio``, which failed to migrate asynchronously, before giving up on it.", "Each pass after the first follows a transient failure (-EAGAIN: a raced reference, a locked or writeback folio). Called in process context, without locks: replacements may sleep."
   "``tlb_gather_batch_max``", "``mm/mmu_gather.c``", "decision", "allowed", "allowed", "How many pages a newly allocated mmu_gather batch holds before tlb_next_batch() moves on; by default MAX_GATHER_BATCH, the capacity of one ...", "Called under the page table lock in munmap, exit and madvise: replacements must not sleep. The kernel clamps the answer to [2, MAX_GATHER_BATCH] (a folio range needs two slots)."
   "``tlb_max_batch_count``", "``mm/mmu_gather.c``", "decision", "allowed", "allowed", "How many extra page batches (of tlb_gather_batch_max() pages each) an mmu_gather may allocate to defer freeing unmapped pages before it ...", "Called under the page table lock in munmap, exit and madvise: replacements must not sleep."
   "``tlb_max_table_batch``", "``mm/mmu_gather.c``", "decision", "allowed", "allowed", "How many page tables an mmu_gather queues for an RCU-deferred free before it flushes the batch; by default MAX_TABLE_BATCH, one page of ...", "Called while unmapping or freeing page tables, possibly with a page table lock held: replacements must not sleep. The kernel clamps the answer to [1, MAX_TABLE_BATCH]."
   "``oom_badness``", "``mm/oom_kill.c``", "decision", "allowed", "allowed", "oom_badness - heuristic function to determine which candidate task to kill ``p``: task struct of which task we should calculate ``totalpages``: ...", "-"
   "``oom_badness_score``", "``mm/oom_kill.c``", "decision", "allowed", "allowed", "Initial eligibility checks and the LONG_MIN sentinel remain in the caller.", "-"
   "``out_of_memory``", "``mm/oom_kill.c``", "decision", "refused: mm_memcg_stats", "refused: blk_ctx_rq_lists", "The whole OOM response for ``oc`` (notifiers, victim choice, kill or panic).", "Called with oom_lock held from the page allocator or memcg charge path; replacements may sleep."
   "``__wb_calc_thresh``", "``mm/page-writeback.c``", "decision", "allowed", "allowed", "__wb_calc_thresh - ``wb``'s share of dirty threshold ``dtc``: dirty_throttle_context of interest ``thresh``: dirty throttling or dirty background ...", "For dirty throttling limit, the term ""dirty"" in the context of dirty balancing includes all PG_dirty and PG_writeback pages. In the other normal situations, it acts more gently by throttling the tasks more (rather than completely block them) when the wb dirty pages go high."
   "``dirty_poll_interval``", "``mm/page-writeback.c``", "decision", "allowed", "allowed", "After a task dirtied this many pages, balance_dirty_pages_ratelimited() will look to see if it needs to start dirty throttling.", "So scale it near-sqrt to the safety margin (the number of pages we may dirty without exceeding the dirty limits)."
   "``domain_dirty_limits``", "``mm/page-writeback.c``", "void", "allowed", "allowed", "domain_dirty_limits - calculate thresh and bg_thresh for a wb_domain ``dtc``: dirty_throttle_control of interest Calculate ``dtc``->thresh and ...", "-"
   "``node_dirty_ok``", "``mm/page-writeback.c``", "decision", "allowed", "allowed", "node_dirty_ok - tells whether a node is within its dirty limits ``pgdat``: the node to check Return: %true when the dirty pages in ``pgdat`` are ...", "-"
   "``wb_dirty_limits``", "``mm/page-writeback.c``", "void", "allowed", "allowed", "-", "-"
   "``wb_max_pause``", "``mm/page-writeback.c``", "decision", "allowed", "allowed", "-", "-"
   "``wb_min_pause``", "``mm/page-writeback.c``", "decision", "allowed", "allowed", "-", "-"
   "``wb_over_bg_thresh``", "``mm/page-writeback.c``", "decision", "refused: mm_memcg_stats", "allowed", "wb_over_bg_thresh - does ``wb`` need to be written back? ``wb``: bdi_writeback of interest Determines whether background writeback should keep ...", "-"
   "``wb_position_ratio``", "``mm/page-writeback.c``", "void", "allowed", "allowed", "Dirty position control.", "(o) global/bdi setpoints We want the dirty pages be balanced around the global/wb setpoints."
   "``wb_update_dirty_ratelimit``", "``mm/page-writeback.c``", "void", "allowed", "allowed", "Maintain wb->dirty_ratelimit, the base dirty throttle rate.", "-"
   "``wb_update_write_bandwidth``", "``mm/page-writeback.c``", "void", "allowed", "allowed", "-", "-"
   "``__alloc_frozen_pages_noprof``", "``mm/page_alloc.c``", "decision", "refused: mm_buddy", "refused: vfs_dentry_tree", "Allocate 2^``order`` frozen pages for ``gfp``, preferring ``preferred_nid`` within ``nodemask`` (fast path, then slowpath reclaim, compaction and OOM).", "Called in any context the gfp mask permits: replacements must not sleep unless ``gfp`` allows direct reclaim, and must not recurse into the page allocator for the same request."
   "``__setup_per_zone_wmarks``", "``mm/page_alloc.c``", "void", "allowed", "allowed", "Replaceable, producing each zone's watermarks as the zone_wmarks defined OQueue.", "-"
   "``__zone_watermark_ok``", "``mm/page_alloc.c``", "decision", "allowed", "allowed", "Return true if free base pages are above 'mark'.", "Checking now avoids taking the zone lock to check in the allocation paths if no pages are free."
   "``compact_initial_priority``", "``mm/page_alloc.c``", "decision", "allowed", "allowed", "The compaction priority of the first direct compaction of an allocation (``compact_first``: costly or unmovable high-order requests, which ...", "Called in the allocation slow path, which may sleep: so may replacements. The kernel clamps it to [MIN_COMPACT_PRIORITY, INIT_COMPACT_PRIORITY]."
   "``compact_retry_priority``", "``mm/page_alloc.c``", "decision", "allowed", "allowed", "The compaction priority the allocator retries at after direct compaction failed at ``prio``: by default one step more thorough, down to ...", "Called in the allocation slow path, which may sleep: so may replacements."
   "``find_next_best_node``", "``mm/page_alloc.c``", "decision", "allowed", "allowed", "Called while building zonelists, at boot and on memory hotplug; replacements must not sleep.", "-"
   "``should_compact_retry``", "``mm/page_alloc.c``", "decision", "allowed", "allowed", "Whether a costly or high-order allocation that compaction did not satisfy goes round the slow path again (reclaim, then compact, maybe at a ...", "Called in process context by an allocation that may block: replacements may sleep."
   "``should_reclaim_retry``", "``mm/page_alloc.c``", "decision", "refused: mm_buddy", "allowed", "Whether the allocator slowpath retries direct reclaim or goes on to the OOM path.", "-"
   "``should_try_claim_block``", "``mm/page_alloc.c``", "decision", "allowed", "allowed", "Called under zone->lock with interrupts off, so replacements must not sleep, allocate or take locks.", "-"
   "``zone_allows_reclaim``", "``mm/page_alloc.c``", "decision", "allowed", "allowed", "Whether an allocation preferring ``local_zone``'s node runs node reclaim on ``zone``'s node, when vm.zone_reclaim_mode is set and ``zone`` is below ...", "Called from the page allocator's fast path, in any context: replacements must not sleep."
   "``is_folio_zero_filled``", "``mm/page_io.c``", "decision", "allowed", "allowed", "Whether swap-out records ``folio`` in the swap device's zeromap instead of writing it, which the default does when every word is zero.", "Called with ``folio`` locked, in reclaim: replacements must not sleep, and may return false for any folio (it is written), but true only for a folio that is zero-filled, or its data is lost."
   "``pcpu_should_reclaim_chunk``", "``mm/percpu-vm.c``", "decision", "allowed", "allowed", "Called from free_percpu() with pcpu_lock held and irqs off: replacements must not sleep.", "-"
   "``get_init_ra_size``", "``mm/readahead.c``", "decision", "allowed", "allowed", "Set the initial window size, round to next power of 2 and square for small size, x 4 for medium, and x 2 for large for 128k (32 page) max ...", "-"
   "``get_next_ra_size``", "``mm/readahead.c``", "decision", "allowed", "allowed", "Get the previous window size, ramp it up, and return it as the new window size.", "-"
   "``ra_window``", "``mm/readahead.c``", "decision", "allowed", "allowed", "Size, in pages, of the readahead window starting at ractl->ra->start: ``proposed`` is the size Linux chose, which the default returns.", "Called in the reading task's context, which may hold the mapping's invalidate_lock; replacements must not sleep or take locks. ``async`` is true for asynchronous readahead, triggered by reaching a PG_readahead folio, and false for synchronous readahead on a cache miss of ``req_count`` pages."
   "``shmem_default_max_blocks``", "``mm/shmem.c``", "decision", "allowed", "allowed", "Replaceable, like shmem_default_max_inodes(): the default size limit of a tmpfs mount, in pages.", "Called when tmpfs is mounted; replacements may sleep."
   "``shmem_default_max_inodes``", "``mm/shmem.c``", "decision", "allowed", "allowed", "-", "-"
   "``shmem_prefer_huge_alignment``", "``mm/shmem.c``", "decision", "allowed", "allowed", "Choose between the two candidates already checked by shmem.", "-"
   "``shrink_scan_delta``", "``mm/shrinker.c``", "decision", "allowed", "allowed", "How many of the ``freeable`` objects of ``shrinker`` this pass asks to scan, before deferred work is added and the total is capped at twice ...", "Called from slab reclaim in process context; replacements may sleep."
   "``shuffle_pick_tail``", "``mm/shuffle.c``", "decision", "allowed", "allowed", "Whether a freed high-order page goes to the tail (true) or head of its free list; by default a random bit.", "Called from __free_one_page() with zone->lock held: replacements must not sleep."
   "``shuffle_valid_page``", "``mm/shuffle.c``", "decision", "refused: init_text", "refused: init_text", "Which pfn is an acceptable swap partner during a zone shuffle (at boot and memory online).", "Called with zone->lock held: replacements must not sleep, and may only return NULL or a page the default would accept."
   "``slab_want_init_on_alloc``", "``mm/slab.h``", "decision", "allowed", "allowed", "Called on every slab allocation, in any context, so replacements must not allocate, sleep or take locks.", "-"
   "``calc_slab_order``", "``mm/slub.c``", "decision", "allowed", "allowed", "Calculate the order of allocation given an slab object size.", "Replaceable, like calculate_order(): called as a cache is created, with slab_mutex held, so replacements may sleep."
   "``calculate_order``", "``mm/slub.c``", "decision", "allowed", "allowed", "The page order of a new cache's slabs for objects of ``size``, up to MAX_PAGE_ORDER, or a negative errno.", "Called as the cache is created, with slab_mutex held; replacements may sleep."
   "``calculate_sheaf_capacity_v2``", "``mm/slub.c``", "decision", "allowed", "allowed", "The sheaf capacity of a new cache whose objects take ``object_size`` bytes.", "Called at cache creation, under slab_mutex: replacements must not sleep."
   "``slab_alloc_note``", "``mm/slub.c``", "void", "allowed", "allowed", "Observation for a lifetime policy, from caches that have twins and from the twins: the object just allocated, and the object about to be ...", "-"
   "``slab_free_note``", "``mm/slub.c``", "void", "allowed", "allowed", "-", "-"
   "``slab_keep_empty``", "``mm/slub.c``", "decision", "allowed", "allowed", "Whether an empty slab of ``s`` should stay on its node's partial list (true) or be returned to the page allocator (false), given that the list ...", "Called with the node's list_lock held and interrupts off, so replacements must not sleep."
   "``slab_lifetime_class``", "``mm/slub.c``", "decision", "allowed", "allowed", "Lifetime classes.", "-"
   "``slab_pick_score``", "``mm/slub.c``", "decision", "allowed", "allowed", "Slab-level allocator policy, with slab_keep_empty() above.", "-"
   "``slab_place``", "``mm/slub.c``", "decision", "allowed", "allowed", "slab_place(): where a slab goes on the partial list when it joins it.", "-"
   "``slab_sheaf_target``", "``mm/slub.c``", "decision", "allowed", "allowed", "Run-time sheaf capacity, chosen by a policy.", "-"
   "``slub_sheaf_base_capacity``", "``mm/slub.c``", "decision", "allowed", "allowed", "The base sheaf capacity for objects of ``size`` bytes, before it is rounded up so that a sheaf fills a kmalloc size bucket.", "The default is roughly the formula that was used for percpu partial slabs, divided by two as there are two percpu sheaves, which should result in similar lock contention (barn or list_lock). The answer is clamped to [1, SLAB_SHEAF_MAX]."
   "``folio_mark_accessed``", "``mm/swap.c``", "void", "refused: mm_cpu_fbatches", "refused: fs_ext4_orphan_list", "Note an access to a folio that page tables do not record (read(), write(), buffer heads).", "Called from any context that can touch a folio, without LRU locks."
   "``lru_add``", "``mm/swap.c``", "action", "action", "allowed", "Add a folio from a folio_batch to the LRU: a new folio, or one put back after isolation (migration's new folios among them).", "Called with lruvec->lru_lock held and IRQs off."
   "``lru_note_cost_unlock_irq``", "``mm/swap.c``", "void", "allowed", "allowed", "How IO and rotation work done on ``lruvec``'s anon or file list is charged to the scan-balance costs of ``lruvec`` and its ancestors, and how ...", "Called with lruvec->lru_lock held and IRQs disabled: replacements must not sleep, and must release the lock exactly as the default does."
   "``__swapin_nr_pages``", "``mm/swap_state.c``", "decision", "allowed", "allowed", "How many pages of swap to read ahead around a swap fault.", "Called in the faulting task; replacements should not sleep."
   "``unuse_resched_interval``", "``mm/swapfile.c``", "decision", "allowed", "allowed", "Every how many swap slots the swapoff scan in find_next_to_unuse() offers to reschedule; by default LATENCY_LIMIT.", "Called from swapoff in process context without locks: replacements may sleep."
   "``__vm_enough_memory``", "``mm/util.c``", "decision", "allowed", "allowed", "The overcommit decision.", "Called from mmap, brk, mremap and others, often with mmap_lock held, so replacements should not sleep. The default charges ``pages`` to vm_committed_as and uncharges them if it refuses; a replacement that admits without falling through must charge them with vm_acct_memory()."
   "``vm_commit_limit``", "``mm/util.c``", "decision", "allowed", "allowed", "The commit limit, in pages, under OVERCOMMIT_NEVER.", "Called without locks; replacements must not sleep."
   "``anon_vma_compatible``", "``mm/vma.c``", "decision", "allowed", "allowed", "Rough compatibility check to quickly see if it's even worth looking at sharing an anon_vma.", "-"
   "``can_vma_merge_after``", "``mm/vma.c``", "decision", "allowed", "allowed", "Return true if we can merge this (vm_flags,anon_vma,file,vm_pgoff) beyond (at a higher virtual address and file offset than) the vma.", "-"
   "``can_vma_merge_before``", "``mm/vma.c``", "decision", "allowed", "allowed", "Return true if we can merge this (vm_flags,anon_vma,file,vm_pgoff) in front of (at a lower virtual address and file offset than) the vma.", "Replaceable, like can_vma_merge_after() and anon_vma_compatible(): called with mmap_lock held, so replacements should not sleep."
   "``classify_va_fit_type``", "``mm/vmalloc.c``", "decision", "allowed", "allowed", "How a free vmap area ``va`` is split to carve out [``nva_start_addr``, +``size``).", "-"
   "``lazy_max_pages``", "``mm/vmalloc.c``", "decision", "allowed", "allowed", "How many lazily freed vmap pages trigger a purge.", "Called as vmalloc areas are freed, possibly in atomic context: replacements must not sleep."
   "``vmap_purge_threshold``", "``mm/vmalloc.c``", "decision", "allowed", "allowed", "Below how many free bits a fully used (free + dirty) vmap block is purged during regular operation; by default VMAP_PURGE_THRESHOLD, a ...", "Called with vb->lock held: replacements must not sleep."
   "``vmpressure``", "``mm/vmpressure.c``", "void", "allowed", "allowed", "Whether and how a reclaim pass's scanned/reclaimed counts are accounted as pressure on ``memcg``: the window, the level, the memcg's socket ...", "Called from reclaim in process context with no spinlock held: replacements may sleep, but should be short, as reclaim waits for them."
   "``vmpressure_calc_level``", "``mm/vmpressure.c``", "decision", "allowed", "allowed", "The pressure level for ``reclaimed`` of ``scanned`` pages.", "Called in reclaim and from the vmpressure work item, without locks; replacements should not sleep, to keep reclaim going."
   "``vmpressure_prio``", "``mm/vmpressure.c``", "void", "allowed", "allowed", "vmpressure_prio() - Account memory pressure through reclaimer priority level ``gfp``: reclaimer's gfp mask ``memcg``: cgroup memory controller ...", "-"
   "``vmpressure_window``", "``mm/vmpressure.c``", "decision", "allowed", "allowed", "How many pages ``memcg``'s reclaim must scan before vmpressure evaluates and reports a level; by default vmpressure_win.", "Called from reclaim, in one place under vmpr->sr_lock: replacements must not sleep."
   "``consider_reclaim_throttle``", "``mm/vmscan.c``", "void", "allowed", "allowed", "After a direct reclaim pass over ``pgdat``, whether to wake tasks throttled for lack of progress, or to throttle the caller ...", "Called in process context without locks: replacements may sleep."
   "``folio_inactive_verdict``", "``mm/vmscan.c``", "decision", "allowed", "allowed", "The verdict on a folio at the tail of the inactive list once its page table references have been counted (``referenced_ptes``, at least 1 if ...", "The folio is locked and isolated; no LRU lock is held."
   "``folio_keep_active``", "``mm/vmscan.c``", "decision", "allowed", "allowed", "Whether a folio at the tail of the active list gets another trip around it, rather than moving to the inactive list.", "``referenced`` is folio_referenced()'s count of its page table references (-1 on rmap lock contention), which also cleared them. The folio is isolated; no locks are held and the caller may sleep."
   "``get_scan_count``", "``mm/vmscan.c``", "void", "allowed", "allowed", "Determine how aggressively the anon and file LRU lists should be scanned. nr[0] = anon inactive folios to scan; nr[1] = anon active folios ...", "-"
   "``inactive_is_low``", "``mm/vmscan.c``", "decision", "allowed", "allowed", "The inactive anon list should be small enough that the VM never has to do too much work.", "-"
   "``isolate_folios``", "``mm/vmscan.c``", "decision", "refused: mm_memcg_stats", "refused: fs_ext4_orphan_list", "MGLRU's choice of which type (anon/file) and tier to isolate from the oldest generation, and the isolation itself into ``list``; ...", "Called from reclaim in process context with no LRU lock held: replacements may sleep."
   "``lru_candidates``", "``mm/vmscan.c``", "void", "allowed", "allowed", "Propose folios for isolate_lru_folios() to take from ``c``->lru before it scans the list from its tail, which fills whatever of ``c``->nr_to_scan ...", "Called with ``c``->lruvec's lru_lock held and IRQs off."
   "``lruvec_scan_list``", "``mm/vmscan.c``", "decision", "allowed", "allowed", "The list reclaim scans for ``lru``'s folios, from its tail.", "Called with lruvec->lru_lock held and IRQs off."
   "``reclaim_batch_pages``", "``mm/vmscan.c``", "decision", "allowed", "allowed", "How many pages of ``lru`` shrink_lruvec() isolates and scans at a time; by default SWAP_CLUSTER_MAX.", "Called in process context between batches: replacements may sleep. Larger batches hold the LRU lock and cond_resched() less often."
   "``reclaim_next_priority``", "``mm/vmscan.c``", "decision", "allowed", "allowed", "The priority of reclaim's next pass over the LRUs, after a pass at sc->priority fell short of its target.", "Direct reclaim, node reclaim and kswapd call it in process context: replacements may sleep, and must return less than sc->priority, or reclaim does not end. Each pass scans lru_size >> priority pages of each list, so the default, one step down, doubles the scan; below 0 (1 for kswapd) reclaim gives up."
   "``scan_folios``", "``mm/vmscan.c``", "decision", "refused: mm_memcg_stats", "refused: fs_ext4_orphan_list", "MGLRU's isolation of up to ``nr_to_scan`` folios of ``type`` from the oldest generation of ``lruvec`` onto ``list`` for eviction, sorting the rest.", "Called with lruvec->lru_lock held and interrupts off: replacements must not sleep."
   "``scan_folios_budget``", "``mm/vmscan.c``", "decision", "allowed", "allowed", "How many folios scan_folios() may scan of ``lruvec``'s oldest generation of ``type``, from ``tier`` up, for one eviction batch: ``nr_to_scan`` by ...", "Called with lruvec->lru_lock held and interrupts off: replacements must not sleep."
   "``should_continue_reclaim``", "``mm/vmscan.c``", "decision", "allowed", "allowed", "Reclaim/compaction is used for high-order allocation requests.", "It will give up earlier than that if there is difficulty reclaiming pages."
   "``should_run_aging``", "``mm/vmscan.c``", "decision", "allowed", "allowed", "-", "-"
   "``shrink_node``", "``mm/vmscan.c``", "void", "refused: mm_memcg_stats", "refused: vfs_dentry_tree", "One reclaim pass over ``pgdat``'s LRUs and slabs, for direct reclaim, kswapd and node reclaim, at sc->priority.", "Called in process context: replacements may sleep."
   "``shrink_node_skip``", "``mm/vmscan.c``", "decision", "allowed", "allowed", "Whether to skip one reclaim pass over ``pgdat``'s LRUs and slabs, for direct reclaim, kswapd and node reclaim, at sc->priority; never by ...", "Called in process context: replacements must not sleep."
   "``extfrag_for_order``", "``mm/vmstat.c``", "decision", "allowed", "allowed", "Calculates external fragmentation within a zone wrt the given order.", "Replaceable, like fragmentation_index(): called by compaction and for /proc and debugfs reports, without locks; replacements must not sleep. It is defined as the percentage of pages found in blocks of size less than 1 << order."
   "``fragmentation_index``", "``mm/vmstat.c``", "decision", "allowed", "allowed", "The fragmentation index of ``zone`` for ``order``, from -1000 to 1000, by which compaction decides whether an allocation failure is due to ...", "Replacements must not sleep."
   "``unusable_free_index``", "``mm/vmstat.c``", "decision", "allowed", "allowed", "That index, from 0 (no fragmentation) to 1000, for ``order`` given the zone's free-page counts in ``info``.", "Called with the zone lock held and interrupts off while a debugfs file is read: replacements must not sleep."
   "``workingset_refault_recent``", "``mm/workingset.c``", "decision", "allowed", "allowed", "Whether a refaulting folio counts as part of the working set (it is activated and the refault is counted as a workingset refault), given ...", "Called from workingset_refault() in process context: replacements must not sleep."
   "``workingset_test_recent``", "``mm/workingset.c``", "decision", "refused: mm_memcg_stats", "allowed", "Whether a refaulting folio is activated (and counted as a workingset refault) is this decision.", "Called in process context, from workingset_refault() with ``flush``, and from cachestat() under RCU without: replacements may sleep only if ``flush``."
   "``get_fullness_group``", "``mm/zsmalloc.c``", "decision", "allowed", "allowed", "The fullness group a zspage of ``class`` is listed in, which orders allocation (fullest partial zspages first) and compaction (sources from ...", "-"
   "``zs_can_compact``", "``mm/zsmalloc.c``", "decision", "allowed", "allowed", "How many pages compacting ``class`` may free, which decides whether zs_compact() migrates objects of the class at all and how long it keeps ...", "Called with the pool lock held: replacements must not sleep."
   "``zswap_backend_create``", "``mm/zswap.c``", "decision", "refused: mm_shrinkers", "allowed", "Replaceables: the storage backend of a zswap_pool (default: zsmalloc, in the zs_pool zswap_entry_zs_pool() picks). backend_create chooses ...", "Create/destroy run in process context and may sleep; the handle operations may run with spinlocks held or in reclaim and must not sleep. read_begin fills at most 2 sg entries."
   "``zswap_backend_destroy``", "``mm/zswap.c``", "void", "refused: mm_shrinkers", "allowed", "-", "-"
   "``zswap_backend_free``", "``mm/zswap.c``", "void", "refused: mm_zsmalloc", "refused: fs_ext4_orphan_list", "-", "-"
   "``zswap_backend_malloc``", "``mm/zswap.c``", "decision", "refused: mm_zsmalloc", "allowed", "-", "-"
   "``zswap_backend_read_begin``", "``mm/zswap.c``", "void", "allowed", "allowed", "-", "-"
   "``zswap_backend_read_end``", "``mm/zswap.c``", "void", "allowed", "allowed", "-", "-"
   "``zswap_backend_total_pages``", "``mm/zswap.c``", "decision", "allowed", "allowed", "-", "-"
   "``zswap_backend_write``", "``mm/zswap.c``", "void", "allowed", "allowed", "-", "-"
   "``zswap_entry_zs_pool``", "``mm/zswap.c``", "decision", "allowed", "allowed", "Replaceables: the zsmalloc pool an entry of ``pool`` is stored in (default: the single pool->zs_pool), a pool's footprint, and hooks run when ...", "-"
   "``zswap_load_exclusive``", "``mm/zswap.c``", "decision", "allowed", "allowed", "Whether a load of ``folio`` into the swapcache drops the zswap copy (exclusive load: the folio is dirtied and the entry freed) or keeps it, so ...", "Called with ``folio`` locked in process context: replacements may sleep."
   "``zswap_pool_created``", "``mm/zswap.c``", "void", "allowed", "allowed", "-", "-"
   "``zswap_pool_destroying``", "``mm/zswap.c``", "void", "allowed", "allowed", "-", "-"
   "``zswap_pool_total_pages``", "``mm/zswap.c``", "decision", "allowed", "allowed", "-", "-"
   "``zswap_shrink_max_failures``", "``mm/zswap.c``", "decision", "allowed", "allowed", "How many failed memcg tree walks or memcg shrinks the global zswap shrinker tolerates before it gives up until it is next queued.", "Called from the shrink work item in process context: replacements may sleep."

Replaceables and arg-rewritables that sample modules define, and those the livepatches under ``tools/oqueue/livepatch`` add. The running kernel does not check eBPF replacements or arg-rewriters of them; ``check.py`` and ``check-patch.py --reach`` do.

.. csv-table::
   :header: "Name", "File", "Kind", "Purpose"
   :widths: 20 34 10 36

   "``alloc_pages_decision``", "``tools/oqueue/livepatch/decision-split/__alloc_frozen_pages_noprof.klp.patch``", "decision", "The allocation flags of the first, fast-path attempt of an allocation of 2^``order`` pages for ``gfp`` (after current_gfp_context()) in ``ac``, from ..."
   "``thp_numa_fault_decision``", "``tools/oqueue/livepatch/decision-split/do_huge_pmd_numa_page.klp.patch``", "decision", "The node to migrate ``folio``, the THP that the PMD of the NUMA hinting fault ``vmf`` maps, to, or NUMA_NO_NODE to leave it where it is."
   "``thp_wp_fault_decision``", "``tools/oqueue/livepatch/decision-split/do_huge_pmd_wp_page.klp.patch``", "decision", "How a write fault ``vmf`` on a THP PMD mapping that cannot be reused is resolved: split the PMD and let the PTE fault copy the page written ..."
   "``ext4_mb_extent_better``", "``tools/oqueue/livepatch/decision-split/ext4_mb_measure_extent.klp.patch``", "decision", "Whether the free extent ``ex`` that the scan found for ``ac`` is better than ``ac``'s best so far, ac->ac_b_ex: EXT4_MB_EXTENT_SKIP, _BEST, or _USE ..."
   "``hpage_collapse_scan_file_decision``", "``tools/oqueue/livepatch/decision-split/hpage_collapse_scan_file.klp.patch``", "decision", "Whether to collapse the huge-page-sized range of ``file``'s page cache at index ``start`` (mapped by ``mm``, for khugepaged) into a THP, once ..."
   "``hpage_collapse_scan_decision``", "``tools/oqueue/livepatch/decision-split/hpage_collapse_scan_pmd.klp.patch``", "decision", "Whether to collapse the anonymous huge-page-sized range at ``start_addr`` of ``vma`` into a THP, once hpage_collapse_scan_pmd() found every PTE ..."
   "``kcompactd_should_work``", "``tools/oqueue/livepatch/decision-split/kcompactd_do_work.klp.patch``", "decision", "Whether kcompactd compacts ``zone``, a populated zone of its node that compaction has not deferred, for an allocation of ``order`` with ..."
   "``oom_victim_decision``", "``tools/oqueue/livepatch/decision-split/out_of_memory.klp.patch``", "decision", "How out_of_memory() resolves ``oc``, once neither the OOM notifiers nor an exiting current did: kill the task with the highest oom_badness() ..."
   "``sched_pick_dl_decision``", "``tools/oqueue/livepatch/decision-split/pick_task_dl.klp.patch``", "decision", "The -deadline entity, task or server, that ``rq`` runs next, or NULL to let lower classes run."
   "``should_reclaim_retry_decision``", "``tools/oqueue/livepatch/decision-split/should_reclaim_retry.klp.patch``", "decision", "Whether a retry of direct reclaim is viable for the allocation, after ``no_progress_loops`` reclaim rounds in a row without progress (at most ..."
   "``shrink_node_decision``", "``tools/oqueue/livepatch/decision-split/shrink_node.klp.patch``", "decision", "Whether one reclaim pass of shrink_node() reclaims from ``memcg``'s ``lruvec`` (SHRINK_NODE_RECLAIM) or skips it (SHRINK_NODE_SKIP), at ..."
   "``ractl_max_pages``", "``tools/oqueue/livepatch/ra-max.patch``", "decision", "-"
   "``demo_window``", "``samples/oqueue/oqueue_arg_rewriter.c``", "arg-rewritable", "An arg-rewriter on a function made arg-rewritable in place, and the guard that bounds it (see <linux/oqueue_arg_rewrite.h>). demo_window() ..."
   "``sample_period``", "``samples/oqueue/oqueue_sample.c``", "decision", "-"

.. catalog-end
