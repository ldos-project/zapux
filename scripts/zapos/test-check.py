#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""
Unit test of scripts/zapos/check.py on a toy kernel and toy policies: C
files laid out like the kernel tree and compiled here with gcc
-fcallgraph-info into a separate build directory with kbuild's .cmd files
and a System.map, a toy module's source, two livepatch source patches, and
eBPF objects compiled with clang.

    scripts/zapos/test-check.py

Checks: an eBPF replacement of a replaceable that reaches a protected set is
an error (the kernel refuses it), one of a replaceable that writes nothing
is not, and a "___flavor" suffix of its type is dropped; a kfunc that
writes a protected set, called by an observer, is a warning (an error with
--strict) unless it is flagged KF_ZAPOS_TRUSTED in the sources or given to
--allow, and kfuncs called through a subprogram are seen; a guard may
call its replaceable's default, a warning when that writes a protected
set; an eBPF replacement of a replaceable a module adds that reaches a
protected set is an error (the kernel does not check it), and so is the
module adding it, or adding one whose only protected write is an
unreviewed indirect call (it fails closed, for its arg-rewriters too),
which --why-refused lists; a module's replacement of a refused
replaceable is only a note; the order rule: an arg-rewriter of a
replaceable that writes a protected FREE set is allowed, one of a
replaceable that writes a SEMANTICORDER cache is an error, as is a
replacement of it, and of a replaceable of actions whose applier writes
it; the replaceable a patch adds is vetted over the patched code compiled
again (allowed for a decision, an error for a writer), a patch's change to
a protected set's writer is a warning; exit status and --json;
--require-guards warns of a replacement whose replaceable no guard among
the inputs or in an oqueuefs "guards" file guards, and of a policy no
guard of its name or of "*" guards. Exit status 0 if all pass; 0 with a
message if gcc, clang or bpftool is missing.
"""
import difflib
import json
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
CHECK = os.path.join(HERE, 'check.py')

HEADER = r'''
#define ZAPOS_PROTECTED_VAR(name, sym, order)
#define ZAPOS_RECONSTRUCTIBLE_VAR(name, sym, order, fn)
#define ZAPOS_CACHE_VAR(name, sym, order, fn)
#define ZAPOS_WRITES(set, fn)
#define BTF_ID_FLAGS(...)
#define noinline __attribute__((noinline))
#define ZAPOS_REPLACEABLE_FN(storage, name, ret, p) \
	storage ret oqueue_replaceable_##name(p)
#define ZAPOS_REPLACEABLE_FN_ACT(storage, name, p) \
	storage int oqueue_replaceable_##name(p)
#define ZAPOS_REPLACEABLE_DEFINE(name, ret, p) \
	noinline ret oqueue_replaceable_##name(p)
#define DESC(name) int oqueue_replaceable_desc_##name; \
	int oqueue_arg_rewritable_desc_##name
void runq_add(int x);
void lru_put(int x);
void fifo_push(int x);
int toy_attach(void *fn);
#define oqueue_attach_replacement(name, fn) toy_attach((void *)(fn))
'''

SRC = {
    'include/toy.h': HEADER,
    # A protected and a reconstructible set, and the kfuncs.
    'kernel/runq.c': r'''
#include "toy.h"
int runq[16];
ZAPOS_PROTECTED_VAR(toy_runq, runq, ZAPOS_ORDER_FREE);
int lru[16];
ZAPOS_RECONSTRUCTIBLE_VAR(toy_lru, lru, ZAPOS_ORDER_FREE, lru_rebuild);

noinline void runq_add(int x)
{
	runq[x & 15] = x;
}
ZAPOS_WRITES(toy_runq, runq_add);

noinline void lru_put(int x)
{
	lru[x & 15] = x;
}
ZAPOS_WRITES(toy_lru, lru_put);

/* A queue whose order is its contents. */
int fifo[16];
ZAPOS_CACHE_VAR(toy_fifo, fifo, ZAPOS_ORDER_SEMANTICORDER, fifo_purge);

noinline void fifo_push(int x)
{
	fifo[x & 15] = x;
}
ZAPOS_WRITES(toy_fifo, fifo_push);

noinline void bpf_toy_store(int x) { runq_add(x); }
noinline void bpf_toy_trusted(int x) { runq_add(x); }
noinline void bpf_toy_lru(int x) { lru_put(x); }
noinline int bpf_toy_read(int x) { return x + 1; }

BTF_ID_FLAGS(func, bpf_toy_trusted, KF_ZAPOS_TRUSTED)
BTF_ID_FLAGS(func, bpf_toy_store)
''',
    # Built-in replaceables.
    'mm/pol.c': r'''
#include "toy.h"
DESC(direct);
DESC(free);
DESC(queue);
DESC(place);

noinline int oqueue_replaceable_direct(int x)
{
	runq_add(x);
	return x;
}

noinline int oqueue_replaceable_free(int x)
{
	return x * 2;
}

noinline int oqueue_replaceable_queue(int x)
{
	fifo_push(x);
	return x;
}

/* A replaceable of actions: its applier writes the queue. */
ZAPOS_REPLACEABLE_FN_ACT(noinline, place, int x)
{
	return 0;
}

static inline __attribute__((always_inline)) void
oqueue_apply_place(int act, int x)
{
	fifo_push(act ? -x : x);
}

noinline void place(int x)
{
	oqueue_apply_place(oqueue_replaceable_place(x), x);
}

noinline int victim(int x)
{
	if (x > 3)
		lru_put(x);
	return x;
}
''',
    # A module: adds a replaceable that writes the protected set, one that
    # calls through a function pointer no indirect.txt entry reviews
    # (fails closed), and replaces a built-in one that writes the set.
    'samples/toy_mod.c': r'''
#include "toy.h"
DESC(modrep);
DESC(modhook);

ZAPOS_REPLACEABLE_DEFINE(modrep, int, int x)
{
	runq_add(x);
	return x;
}

void (*toy_hook)(int);

ZAPOS_REPLACEABLE_DEFINE(modhook, int, int x)
{
	toy_hook(x);
	return x;
}

static int mine(int x) { return x; }

int toy_mod_init(void)
{
	return oqueue_attach_replacement(direct, mine);
}
''',
}

# Livepatches: edits of the sources above.
PATCHES = {
    # A decision split out of victim(): allowed.
    'good.patch': ('mm/pol.c', 'noinline int victim(int x)\n{\n\tif (x > 3)',
                   'ZAPOS_REPLACEABLE_FN(noinline, toy_decide, int, int x)\n'
                   '{\n\treturn x > 3;\n}\n\n'
                   'noinline int victim(int x)\n{\n'
                   '\tif (oqueue_replaceable_toy_decide(x))'),
    # A replaceable that writes the protected set, and a change to its
    # writer.
    'bad.patch': ('kernel/runq.c', 'noinline void runq_add(int x)\n{\n'
                  '\trunq[x & 15] = x;\n}',
                  'noinline void runq_add(int x)\n{\n'
                  '\trunq[x & 15] = x + 0;\n}\n\n'
                  'ZAPOS_REPLACEABLE_FN(noinline, toy_bad, int, int x)\n'
                  '{\n\trunq_add(x);\n\treturn x;\n}'),
}

BPF_HEADER = r'''
#define SEC(s) __attribute__((section(s), used))
#define __ksym __attribute__((section(".ksyms")))
struct oqueue_fn_entry { unsigned long long args[6]; };
struct oqueue_replacement_free {
	int (*replace)(int x); void *replaceable; char policy[16];
};
struct oqueue_replacement_direct___flavor {
	int (*replace)(int x); void *replaceable; char policy[16];
};
struct oqueue_guard_direct {
	_Bool (*check)(int decision, int x); void *replaceable;
};
struct oqueue_replacement_modrep {
	int (*replace)(int x); void *replaceable; char policy[16];
};
struct oqueue_arg_rewriter_direct {
	void (*rewrite)(void *args); void *site; char policy[16];
};
struct oqueue_arg_rewriter_queue {
	void (*rewrite)(void *args); void *site; char policy[16];
};
struct oqueue_replacement_queue {
	int (*replace)(int x); void *replaceable; char policy[16];
};
struct oqueue_replacement_place {
	int (*replace)(int x); void *replaceable; char policy[16];
};
struct oqueue_bpf_observer {
	void (*entry)(const struct oqueue_fn_entry *e); char path[64];
	char policy[16];
};
struct oqueue_bpf_policy { char name[16]; };
struct oqueue_bpf_guard {
	void (*tick)(void); char policy[16]; unsigned int period_ms;
};
struct oqueue_bpf_thread { int (*run)(void); char name[16]; char policy[16]; };
struct oqueue_bpf_weak_observer {
	char name[16]; char path[64]; unsigned int mode; char policy[16];
};
extern int bpf_oqueue_thread_sleep_ms(unsigned int ms) __ksym;
extern void bpf_toy_store(int x) __ksym;
extern void bpf_toy_trusted(int x) __ksym;
extern void bpf_toy_lru(int x) __ksym;
extern int bpf_toy_read(int x) __ksym;
extern int oqueue_replaceable_direct(int x) __ksym;
char LICENSE[] SEC("license") = "GPL";
'''

BPF = {
    # Replaces a replaceable that writes nothing; its kfuncs, one through a
    # subprogram, read, write a reconstructible set, and write the protected
    # set as a trusted side action.
    'good': r'''
static __attribute__((noinline)) int helper(int x)
{
	bpf_toy_trusted(x);
	return bpf_toy_read(x);
}
SEC("struct_ops/good_free")
int good_free(unsigned long long *ctx)
{
	bpf_toy_lru(1);
	return helper((int)ctx[0]);
}
SEC(".struct_ops.link")
struct oqueue_replacement_free good_ops = {
	.replace = (void *)good_free, .policy = "toy",
};
SEC(".struct_ops.link")
struct oqueue_bpf_policy toy_policy = { .name = "toy" };
''',
    # A "___flavor" suffix is dropped, as libbpf does.
    'refused': r'''
SEC("struct_ops/bad_direct")
int bad_direct(unsigned long long *ctx) { return 0; }
SEC(".struct_ops.link")
struct oqueue_replacement_direct___flavor bad_ops = {
	.replace = (void *)bad_direct,
};
''',
    # A guard may call its replaceable's default, but this one writes the
    # protected set again.
    'guard': r'''
SEC("struct_ops/chk")
_Bool chk(unsigned long long *ctx)
{
	return oqueue_replaceable_direct((int)ctx[1]) == (int)ctx[0];
}
SEC(".struct_ops.link")
struct oqueue_guard_direct chk_ops = { .check = (void *)chk };
''',
    # An observer that writes the protected set through an untrusted kfunc.
    'kfunc': r'''
SEC("struct_ops/obs")
void obs(unsigned long long *ctx) { bpf_toy_store(1); }
SEC(".struct_ops.link")
struct oqueue_bpf_observer obs_ops = {
	.entry = (void *)obs, .path = "fn.direct.entry",
};
''',
    'modrep': r'''
SEC("struct_ops/mod_replace")
int mod_replace(unsigned long long *ctx) { return 0; }
SEC(".struct_ops.link")
struct oqueue_replacement_modrep mod_ops = { .replace = (void *)mod_replace };
''',
    # A guard of every policy.
    'pguard': r'''
SEC("struct_ops/tick")
void tick(unsigned long long *ctx) { }
SEC(".struct_ops.link")
struct oqueue_bpf_guard any_ops = {
	.tick = (void *)tick, .policy = "*", .period_ms = 100,
};
''',
    'rewriter': r'''
SEC("struct_ops/rw")
void rw(unsigned long long *ctx) { }
SEC(".struct_ops.link")
struct oqueue_arg_rewriter_direct rw_ops = { .rewrite = (void *)rw };
''',
    # A thread and a weak observer of a policy; an observer that calls a
    # thread's kfunc, which the verifier refuses.
    'thread': r'''
SEC("struct_ops.s/th")
int th(unsigned long long *ctx) { return bpf_oqueue_thread_sleep_ms(10); }
SEC(".struct_ops.link")
struct oqueue_bpf_thread th_ops = {
	.run = (void *)th, .name = "th", .policy = "toy",
};
SEC(".struct_ops.link")
struct oqueue_bpf_weak_observer wk_ops = {
	.name = "wk", .path = "fn.direct.entry", .policy = "toy",
};
SEC("struct_ops/obs2")
void obs2(unsigned long long *ctx) { bpf_oqueue_thread_sleep_ms(1); }
SEC(".struct_ops.link")
struct oqueue_bpf_observer obs2_ops = {
	.entry = (void *)obs2, .path = "fn.direct.entry",
};
''',
    'rwqueue': r'''
SEC("struct_ops/rwq")
void rwq(unsigned long long *ctx) { }
SEC(".struct_ops.link")
struct oqueue_arg_rewriter_queue rwq_ops = { .rewrite = (void *)rwq };
''',
    'queue': r'''
SEC("struct_ops/q")
int q(unsigned long long *ctx) { return 0; }
SEC(".struct_ops.link")
struct oqueue_replacement_queue q_ops = { .replace = (void *)q };
''',
    'place': r'''
SEC("struct_ops/tail")
int tail(unsigned long long *ctx) { return 1; }
SEC(".struct_ops.link")
struct oqueue_replacement_place place_ops = { .replace = (void *)tail };
''',
}

FAILED = []


def expect(cond, what):
    print('%s: %s' % ('ok' if cond else 'FAIL', what))
    if not cond:
        FAILED.append(what)


def write(path, text):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w') as fh:
        fh.write(text)


def build(root):
    """The toy tree in @root/src, built in @root/build as kbuild would."""
    src, bld = os.path.join(root, 'src'), os.path.join(root, 'build')
    for f, t in SRC.items():
        write(os.path.join(src, f), t)
    os.makedirs(bld)
    os.symlink(src, os.path.join(bld, 'source'))
    syms = []
    for f in SRC:
        if not f.endswith('.c'):
            continue
        o = f[:-2] + '.o'
        d, b = os.path.split(o)
        cmd = ('gcc -Wp,-MMD,%s/.%s.d -O2 -fcallgraph-info -I%s/include '
               '-c -o %s %s/%s' % (d, b, src, o, src, f))
        os.makedirs(os.path.join(bld, d), exist_ok=True)
        write(os.path.join(bld, d, '.%s.cmd' % b),
              'savedcmd_%s := %s\n' % (o, cmd))
        subprocess.run(['bash', '-c', cmd], cwd=bld, check=True)
        if not f.startswith('samples/'):	# vmlinux, not a module
            nm = subprocess.run(['nm', os.path.join(bld, o)],
                                capture_output=True, text=True,
                                check=True).stdout
            syms += [l for l in nm.split('\n') if l and not l.startswith(' ')]
    write(os.path.join(bld, 'System.map'), '\n'.join(syms) + '\n')
    for p, (f, old, new) in PATCHES.items():
        with open(os.path.join(src, f)) as fh:
            a = fh.read()
        assert old in a
        b = a.replace(old, new)
        diff = difflib.unified_diff(a.splitlines(True), b.splitlines(True),
                                    'a/' + f, 'b/' + f)
        write(os.path.join(root, p), 'diff --git a/%s b/%s\n' % (f, f) +
              ''.join(diff))
    for n, t in BPF.items():
        write(os.path.join(root, n + '.bpf.c'), BPF_HEADER + t)
        subprocess.run(['clang', '-g', '-O2', '-target', 'bpf', '-c', '-o',
                        os.path.join(root, n + '.bpf.o'),
                        os.path.join(root, n + '.bpf.c')], check=True)
    return src, bld


def run(bld, *args):
    p = subprocess.run([sys.executable, CHECK, '--reach', bld, '--json'] +
                       list(args), capture_output=True, text=True)
    try:
        out = json.loads(p.stdout)
    except ValueError:
        print(p.stdout + p.stderr)
        out = None
    return p.returncode, out


def by_input(out):
    return {os.path.basename(e['input']): e for e in out['policies']}


def findings(e, sev):
    return [f['message'] for f in e['findings'] if f['severity'] == sev]


def main():
    for tool in ('gcc', 'clang', 'bpftool', 'patch'):
        if not shutil.which(tool):
            print('test-check: no %s, skipped' % tool)
            return 0
    root = tempfile.mkdtemp(prefix='zapos-check-test.')
    try:
        src, bld = build(root)
        o = lambda n: os.path.join(root, n)
        rc, out = run(bld, o('good.bpf.o'), o('rewriter.bpf.o'))
        e = by_input(out)
        g = e['good.bpf.o']
        expect(rc == 0 and g['verdict'] == 'OK',
               'replacement of a replaceable that writes nothing: OK')
        kf = {k['name']: k['class'] for k in g['kfuncs']}
        expect(kf == {'bpf_toy_read': 'reads',
                      'bpf_toy_lru': 'writes-recoverable',
                      'bpf_toy_trusted': 'side-action'},
               'kfuncs through a subprogram, classified: %s' % kf)
        expect([m['policy'] for m in g['maps']] == ['toy', 'toy'],
               'the policy of each map')
        r = e['rewriter.bpf.o']
        expect(r['verdict'] == 'OK' and
               r['maps'][0]['reach']['verdict'] == 'ALLOWED',
               'an arg-rewriter of a replaceable that writes a protected '
               'FREE set is allowed')

        rc, out = run(bld, o('rwqueue.bpf.o'), o('queue.bpf.o'),
                      o('place.bpf.o'))
        e = by_input(out)
        sem = 'reaches SEMANTICORDER set toy_fifo (cache)'
        err = findings(e['rwqueue.bpf.o'], 'error')
        expect(rc == 1 and len(err) == 1 and sem in err[0] and
               'oqueue_replaceable_queue -> fifo_push' in err[0] and
               'refuses it at attach time' in err[0],
               'an arg-rewriter of a replaceable that writes a '
               'SEMANTICORDER set: error with its witness')
        err = findings(e['queue.bpf.o'], 'error')
        expect(len(err) == 1 and 'REFUSED' in err[0] and sem in err[0],
               'a replacement of it, though the set is a cache: error')
        err = findings(e['place.bpf.o'], 'error')
        expect(len(err) == 1 and sem in err[0] and
               'oqueue_replaceable_place -> oqueue_apply_place -> '
               'fifo_push' in err[0],
               'a replacement of a replaceable of actions whose applier '
               'writes it: error, through the applier')

        rc, out = run(bld, o('refused.bpf.o'))
        e = by_input(out)['refused.bpf.o']
        err = findings(e, 'error')
        expect(rc == 1 and len(err) == 1 and 'REFUSED' in err[0] and
               'oqueue_replaceable_direct -> runq_add' in err[0] and
               'refuses it at attach time' in err[0],
               'replacement of a protected writer: error with its witness')

        rc, out = run(bld, o('kfunc.bpf.o'))
        e = by_input(out)['kfunc.bpf.o']
        w = findings(e, 'warning')
        expect(rc == 0 and e['verdict'] == 'WARNING' and len(w) == 1 and
               'bpf_toy_store' in w[0] and 'toy_runq' in w[0],
               'an observer\'s kfunc writing a protected set: warning')
        rc, out = run(bld, '--strict', o('kfunc.bpf.o'))
        expect(rc == 1, '... an error with --strict')
        rc, out = run(bld, '--strict', '--allow', 'bpf_toy_store',
                      o('kfunc.bpf.o'))
        expect(rc == 0, '... none if --allow trusts the kfunc')

        rc, out = run(bld, o('guard.bpf.o'))
        e = by_input(out)['guard.bpf.o']
        w = findings(e, 'warning')
        expect(rc == 0 and not findings(e, 'error') and len(w) == 1 and
               'oqueue_replaceable_direct' in w[0],
               'a guard may call its replaceable\'s default, but not one '
               'that writes a protected set: warning')

        rc, out = run(bld, o('thread.bpf.o'))
        e = by_input(out)['thread.bpf.o']
        err = findings(e, 'error')
        got = [(m['kind'], m.get('handle') or m.get('thread'),
                m.get('policy')) for m in e['maps']]
        expect(got == [('thread', 'th', 'toy'), ('weak-observer', 'wk', 'toy'),
                       ('observer', None, None)],
               'a thread and a weak observer of a policy, by name: %s' % got)
        expect(rc == 1 and len(err) == 1 and 'obs2' in err[0] and
               'bpf_oqueue_thread_sleep_ms' in err[0],
               'a thread\'s kfunc outside a thread: error')

        rc, out = run(bld, o('modrep.bpf.o'),
                      os.path.join(src, 'samples/toy_mod.c'))
        e = by_input(out)
        err = findings(e['modrep.bpf.o'], 'error')
        expect(rc == 1 and len(err) == 1 and 'does NOT refuse' in err[0],
               'replacement of a module\'s protected writer: error, the '
               'kernel would not refuse it')
        m = e['toy_mod.c']
        err = findings(m, 'error')
        expect(len(err) == 3 and 'modrep' in err[0] and
               'replaceable modhook' in err[1] and
               'unresolved indirect call at samples/toy_mod.c:' in err[1] and
               'refused only because of 1 unreviewed' in err[1] and
               'arg-rewritable modhook' in err[2] and
               'unresolved indirect call at samples/toy_mod.c:' in err[2] and
               any('replaces direct' in n for n in findings(m, 'note')),
               'module: adding a protected writer is an error, and so is '
               'adding one with an unreviewed indirect call (the kernel\'s '
               'rule), for a replacement and for an arg-rewriter; '
               'replacing one a note')

        rc, out = run(bld, '--require-guards', o('good.bpf.o'))
        w = findings(by_input(out)['good.bpf.o'], 'warning')
        expect(rc == 0 and len(w) == 2 and
               'replaces free, which no guard' in w[0] and
               'policy toy: no guard of its name' in w[1],
               '--require-guards: an unguarded replaceable and policy '
               'are warnings')
        rc, out = run(bld, '--require-guards', '--strict', o('good.bpf.o'))
        expect(rc == 1, '... errors with --strict')
        fs = os.path.join(root, 'oqueuefs')
        write(os.path.join(fs, 'guards'),
              'exit free bpf rejections=0 bpf__oqueue_guard_free_check\n')
        rc, out = run(bld, '--require-guards', '--strict', '--oqueuefs', fs,
                      o('good.bpf.o'), o('pguard.bpf.o'))
        expect(rc == 0 and not findings(by_input(out)['good.bpf.o'],
                                        'warning'),
               '... none when oqueuefs lists a guard of the replaceable '
               'and an input guards "*"')

        rc, out = run(bld, '--why-refused')
        expect(rc == 0 and out['policies'] == [] and
               out['review_queue'] == ['modhook'],
               'check.py --why-refused: the replaceables refused only for '
               'unreviewed calls')

        rc, out = run(bld, o('good.patch'), o('bad.patch'))
        e = by_input(out)
        gp, bp = e['good.patch'], e['bad.patch']
        expect([(a['replaceable'], a['verdict']) for a in gp['adds']] ==
               [('toy_decide', 'ALLOWED')] and gp['verdict'] == 'OK' and
               [r['function'] for r in gp['replaces']] == ['victim'],
               'patch: a split-out decision, compiled again, is allowed; '
               'it replaces victim')
        expect([(a['replaceable'], a['verdict']) for a in bp['adds']] ==
               [('toy_bad', 'REFUSED')] and rc == 1 and
               any('runq_add, which writes protected set toy_runq' in w
                   for w in findings(bp, 'warning')),
               'patch: a replaceable that writes the protected set is an '
               'error; changing its writer a warning')
        with open(os.path.join(src, 'mm/pol.c')) as fh:
            expect('toy_decide' not in fh.read(),
                   'the source tree is left alone')
    finally:
        shutil.rmtree(root)
    print('%d failed' % len(FAILED))
    return 1 if FAILED else 0


if __name__ == '__main__':
    sys.exit(main())
