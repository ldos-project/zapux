#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""
Unit test of scripts/zapos/reach.py and check-reach.py on a toy kernel:
a few C files compiled here with gcc -fcallgraph-info, laid out like the
kernel tree (core code, drivers/, lib/), with the ZAPOS macros reduced to
nothing (the tool reads them from the source text).

    scripts/zapos/test-reach.py

Checks: a direct writer of a protected set is refused, and so is the
caller of a caller of one (in another translation unit); a function that
writes only a reconstructible set, or nothing, is allowed; a replaceable of
actions whose default writes the protected set is allowed (ACTION); a
caller of a nested replaceable (through its static call) reaches what the
replaceable's default writes; a writer inlined into its caller is still
found; a path through a cut-set function (kfree) is not followed; a write
in drivers/ is protected by default, one in a lib/ data-structure library
is not; an unresolved indirect or static call fails closed (refused, with
its site, in the table too), a site reviewed "-" in indirect.txt is
allowed and one resolved there (by type or by name) is followed, a
<file>:<function>:<callee> entry survives a line shift while a
<file>:<line> entry goes stale and is warned about; check-reach.py
--why-refused lists the queue and the counts; header-only writers
(ZAPOS_WRITES_INLINE): the caller that inlined one writes its set, the one
that calls its out-of-line copy reaches it,
a chain of inline writers and a macro around one are followed, a macro
can be the writer, and a mention in a comment, a string or an #ifdef
branch the configuration excludes is not a call; the order rule: a set
declared SEMANTICORDER refuses a replacement of its writer whatever its
class, an arg-rewriter of a function that reaches it (made arg-rewritable
under another name too) and the action of a replaceable of actions whose
applier writes it, with the set and a path, but not when order-allow.txt
excuses the pair; an arg-rewriter that reaches a protected FREE or a
DERIVED set is allowed, one that reaches an unresolved call is not; a set
reached only through the cut set (io_schedule) refuses neither an
arg-rewriter nor a replacement; init code (__init, a replaceable made in
place from it, __meminit without CONFIG_MEMORY_HOTPLUG, an arg-rewritable
in init text) is refused, with no row nor order record in the table; the
generated table assembles and its rows and order records decode to the
same answers. Exit status 0 if all pass.
"""
import os
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import reach  # noqa: E402

TOY = {
    'include/toy.h': r'''
#define ZAPOS_PROTECTED(name, type, member, order)
#define ZAPOS_PROTECTED_VAR(name, sym, order)
#define ZAPOS_RECONSTRUCTIBLE(name, type, member, order, fn)
#define ZAPOS_RECONSTRUCTIBLE_VAR(name, sym, order, fn)
#define ZAPOS_ARG_REWRITABLE_FN_AS(storage, fname, mname, ret, p) \
	storage ret fname(p)
#define ZAPOS_CACHE_VAR(name, sym, order, fn)
#define ZAPOS_WRITES(set, fn)
#define ZAPOS_WRITES_INLINE(set, fn) extern int zapos_unused
#define ZAPOS_REPLACEABLE_INLINE_DEFINE_ACT(name, ...)
#define noinline __attribute__((noinline))
#define __init __attribute__((__section__(".init.text")))
#define __meminit __init
/* A function made replaceable in place: its default holds the body. */
#define ZAPOS_REPLACEABLE_FN(storage, name, ret, t, a)			\
	static inline __attribute__((always_inline)) ret name##_body(t a); \
	noinline ret oqueue_replaceable_##name(t a) { return name##_body(a); } \
	storage ret name(t a) { return oqueue_replaceable_##name(a); }	\
	static inline __attribute__((always_inline)) ret name##_body(t a)
struct list_head { struct list_head *next, *prev; };
static inline void list_add(struct list_head *n, struct list_head *h)
{
	n->next = h->next; h->next = n;
}
void kfree(void *p);
void *xa_store(void *xa, unsigned long i, void *p);
void runq_add(int x);
void runq_middle(int x);
void lru_put(int x);
void fifo_push(int x);
void sort_insert(int x);
void io_schedule(void);
int oqueue_replaceable_place(int x);
int oqueue_replaceable_tail(int x);
int __SCT__oqueue_replace_place(int x);
int __SCT__toy_hook(int x);
struct ops { void (*hook)(int); };
''',
    # The protected set and its writer.
    'kernel/runq.c': r'''
#include "toy.h"
int runq[16];
ZAPOS_PROTECTED_VAR(toy_runq, runq, ZAPOS_ORDER_FREE);

noinline void runq_add(int x)
{
	runq[x & 15] = x;
}
ZAPOS_WRITES(toy_runq, runq_add);

noinline void runq_middle(int x)
{
	runq_add(x + 1);
}

/* kfree is in the cut set: freeing is not the operation. */
noinline void kfree(void *p)
{
	runq_add((long)p);
}

/* So is io_schedule: the plug flush it makes is not the operation. */
noinline void io_schedule(void)
{
	fifo_push(0);
	runq_add(0);
}

/* A queue whose order is its contents, and a list sorted by a key. */
int fifo[16];
ZAPOS_CACHE_VAR(toy_fifo, fifo, ZAPOS_ORDER_SEMANTICORDER, fifo_purge);
int sorted[16];
ZAPOS_RECONSTRUCTIBLE_VAR(toy_sorted, sorted,
			 ZAPOS_ORDER_DERIVED(sort_resort), sort_rebuild);

noinline void fifo_push(int x)
{
	fifo[x & 15] = x;
}
ZAPOS_WRITES(toy_fifo, fifo_push);

noinline void sort_insert(int x)
{
	sorted[x & 15] = x;
}
ZAPOS_WRITES(toy_sorted, sort_insert);
''',
    # Replaceable defaults (what a replacement replaces) and other functions.
    'mm/pol.c': r'''
#include "toy.h"
int lru[16];
ZAPOS_RECONSTRUCTIBLE(toy_lru, int, lru, ZAPOS_ORDER_FREE, lru_rebuild);

/* inlined everywhere, without a call of its own */
static inline void lru_put_inline(int x)
{
	lru[x & 15] = x;
}
ZAPOS_WRITES(toy_lru, lru_put_inline);

noinline void lru_put(int x)
{
	lru_put_inline(x);
}

noinline int oqueue_replaceable_direct(int x)
{
	runq_add(x);
	return x;
}

noinline int oqueue_replaceable_indirect(int x)
{
	runq_middle(x);
	return x;
}

noinline int oqueue_replaceable_recon(int x)
{
	lru_put_inline(x);
	return x;
}

noinline int oqueue_replaceable_free(int x)
{
	kfree(&x);
	return x * 2;
}

/* A replaceable of actions: the default makes the write itself. */
ZAPOS_REPLACEABLE_INLINE_DEFINE_ACT(place, int, x);
noinline int oqueue_replaceable_place(int x)
{
	runq_add(x);
	return 0x7fffffff;
}

/* Its applier, inline in the function that calls the replaceable. */
static inline __attribute__((always_inline)) void
oqueue_apply_place(int act, int x)
{
	if (act != 0x7fffffff)
		runq_add(x);
}

noinline void place(int x)
{
	oqueue_apply_place(__SCT__oqueue_replace_place(x), x);
}

/* One whose default leaves the write to the applier, which pushes. */
ZAPOS_REPLACEABLE_INLINE_DEFINE_ACT(tail, int, x);
noinline int oqueue_replaceable_tail(int x)
{
	return 0;
}

static inline __attribute__((always_inline)) void
oqueue_apply_tail(int act, int x)
{
	fifo_push(act ? -x : x);
}

noinline void tail(int x)
{
	oqueue_apply_tail(oqueue_replaceable_tail(x), x);
}

noinline int oqueue_replaceable_queue(int x)
{
	fifo_push(x);
	return x;
}

noinline int oqueue_replaceable_sorted(int x)
{
	sort_insert(x);
	return x;
}

/* Made arg-rewritable as "plug": it sleeps for I/O. */
ZAPOS_ARG_REWRITABLE_FN_AS(noinline, plug_fn, plug, int, int x)
{
	io_schedule();
	sort_insert(x);
	return x;
}

/* Made arg-rewritable as "win". */
ZAPOS_ARG_REWRITABLE_FN_AS(noinline, win_fn, win, int, int x)
{
	fifo_push(x);
	return x;
}

noinline int oqueue_replaceable_nested(int x)
{
	return __SCT__oqueue_replace_place(x);
}

noinline int oqueue_replaceable_drv(int x)
{
	extern void drv_reset(int);
	drv_reset(x);
	return x;
}

noinline int oqueue_replaceable_libxa(int x)
{
	xa_store(0, x, 0);
	return x;
}

noinline int oqueue_replaceable_hook(struct ops *o, int x)
{
	o->hook(x);
	return x;
}

noinline int oqueue_replaceable_sct(int x)
{
	return __SCT__toy_hook(x);
}
''',
    'drivers/drv.c': r'''
#include "toy.h"
struct list_head drv_list;
noinline void drv_reset(int x)
{
	static struct list_head n;
	if (x)
		list_add(&n, &drv_list);
}
''',
    'lib/xarray.c': r'''
#include "toy.h"
struct list_head xa_nodes;
noinline void *xa_store(void *xa, unsigned long i, void *p)
{
	static struct list_head n;
	list_add(&n, &xa_nodes);
	return p;
}
''',
    'kernel/hooks.c': r'''
#include "toy.h"
static void hook_safe(int x) { }
static void hook_bad(int x) { runq_add(x); }
struct ops safe_ops = { .hook = hook_safe };
struct ops bad_ops = { .hook = hook_bad };
''',
    # Init code: boot code made replaceable in place (its default, on the
    # same line, is init code too), memory-online code (__meminit) and an
    # arg-rewritable in init text.
    'mm/boot.c': r'''
#include "toy.h"
ZAPOS_REPLACEABLE_FN(static __init noinline, boot_pick, int, int, x)
{
	runq_add(x);
	return x;
}

__init noinline void boot_setup(void)
{
	boot_pick(1);
}

__meminit noinline int oqueue_replaceable_memonline(int x)
{
	sort_insert(x);
	return x;
}

ZAPOS_ARG_REWRITABLE_FN_AS(__init noinline, early_fn, early, int, int x)
{
	fifo_push(x);
	return x;
}
''',
    # Header-only writers, declared with ZAPOS_WRITES_INLINE.
    'include/toyq.h': r'''
#include "toy.h"
extern int q[16];
extern int qr;
static inline void q_push(int x)
{
	q[x & 15] = x;
}
ZAPOS_WRITES_INLINE(toy_q, q_push);

/* an inline writer that calls another */
static inline void q_reset(int x)
{
	qr = 0;
	q_push(x);
}
ZAPOS_WRITES_INLINE(toy_qr, q_reset);

/* not tagged: it only calls one */
static inline void q_wrap(int x)
{
	q_reset(x);
}

#define Q_PUSH(x) q_push(x)
#define Q_COUNT() (qr++)
ZAPOS_WRITES_INLINE(toy_qr, Q_COUNT);
''',
    'kernel/q.c': r'''
#include "toyq.h"
int q[16];
int qr;
ZAPOS_PROTECTED_VAR(toy_q, q, ZAPOS_ORDER_FREE);
ZAPOS_CACHE_VAR(toy_qr, qr, ZAPOS_ORDER_FREE, q_purge);

noinline void q_hot(int x) { q_push(x); }
noinline void q_chain(int x) { q_wrap(x); }
noinline void q_macro(int x) { Q_PUSH(x); }
noinline void q_count(void) { Q_COUNT(); }

noinline void q_comment(int x)
{
	/* q_push(x); */
	const char *s = "q_push(x)";
	(void)s;
}

noinline void q_config(int x)
{
#ifdef CONFIG_TOY_OFF
	q_push(x);
#endif
}
''',
    # Built without inlining: calls q_push's out-of-line copy.
    'kernel/qcold.c': r'''
#include "toyq.h"
noinline void q_cold(int x) { q_push(x); }
''',
}

# Extra compiler flags; the configuration the analysis is given.
CFLAGS = {'kernel/qcold.c': ['-fno-inline']}
CONFIG = {'CONFIG_TOY_ON': 'y'}


FAILED = []


def expect(cond, what):
    print('%s: %s' % ('ok' if cond else 'FAIL', what))
    if not cond:
        FAILED.append(what)


def build(root, shift=0):
    """Writes and compiles TOY in @root, mm/pol.c moved down @shift lines."""
    for f, text in TOY.items():
        p = os.path.join(root, f)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, 'w') as fh:
            fh.write('\n' * shift if f == 'mm/pol.c' else '')
            fh.write(text)
    for f in TOY:
        if f.endswith('.c'):
            subprocess.run(['gcc', '-O2', '-fcallgraph-info', '-c', '-I',
                            'include', '-o', f[:-2] + '.o', f] +
                           CFLAGS.get(f, []), cwd=root, check=True)


def graph(root, rules):
    return reach.Graph([root + '/' + f[:-2] + '.ci' for f in TOY
                        if f.endswith('.c')], root, indirect=rules,
                       config=CONFIG)


def rules_file(root, text):
    path = os.path.join(root, 'indirect.txt')
    with open(path, 'w') as fh:
        fh.write(text)
    return path


def flags(g, name):
    q = g.query(name)
    return q and q['flags']


def decode(path, name):
    """The row of @name in the assembled table, decoded as reach.c does."""
    o = path[:-2] + '.o'
    subprocess.run(['gcc', '-c', '-o', o, path], check=True)
    syms = {}
    for l in subprocess.run(['nm', o], capture_output=True, text=True,
                            check=True).stdout.split('\n'):
        if l:
            a, _, s = l.split()
            syms[s] = int(a, 16)
    data = subprocess.run(['objcopy', '-O', 'binary', '-j', '.rodata', o,
                           '/dev/stdout'], capture_output=True,
                          check=True).stdout
    u32 = lambda off: struct.unpack_from('<I', data, off)[0]
    nfns, nsets = u32(syms['zapos_reach_nr_fns']), u32(syms['zapos_reach_nr_sets'])
    st = lambda off: data[syms['zapos_reach_strs'] + off:].split(b'\0')[0].decode()
    rows = []
    for i in range(nfns):
        rows.append(struct.unpack_from('<IIIHHI', data,
                                       syms['zapos_reach_fns'] + 20 * i))
    names = [st(r[0]) for r in rows]
    if names != sorted(names) or name not in names:
        return None
    r = rows[names.index(name)]
    ids = [struct.unpack_from('<H', data, syms['zapos_reach_setlist'] + 2 * (r[1] + k))[0]
           for k in range(r[3])]
    sets = [st(u32(syms['zapos_reach_sets'] + 8 * i)) for i in ids]
    path, x, end = [], r, names.index(name)
    while True:
        path.append(st(x[0]))
        if x[2] == 0xffffffff:
            break
        end = x[2]
        x = rows[x[2]]
    wset = st(u32(syms['zapos_reach_sets'] + 8 * r[5])) if r[5] < nsets else None
    sites = dict(struct.unpack_from('<II', data, syms['zapos_reach_sites'] + 8 * i)
                 for i in range(u32(syms['zapos_reach_nr_sites'])))
    site = st(sites[end]) if end in sites else None
    return dict(flags=r[4], sets=sets, path=path, wset=wset, site=site)


def decode_orders(path):
    """The order records of the assembled table, decoded as reach.c does:
    {(name, kind): (set or None, its order id, path, site)}."""
    o = path[:-2] + '.o'
    subprocess.run(['gcc', '-c', '-o', o, path], check=True)
    syms = {}
    for l in subprocess.run(['nm', o], capture_output=True, text=True,
                            check=True).stdout.split('\n'):
        if l:
            a, _, s = l.split()
            syms[s] = int(a, 16)
    data = subprocess.run(['objcopy', '-O', 'binary', '-j', '.rodata', o,
                           '/dev/stdout'], capture_output=True,
                          check=True).stdout
    u32 = lambda off: struct.unpack_from('<I', data, off)[0]
    st = lambda off: (None if off == 0xffffffff else
                      data[syms['zapos_reach_strs'] + off:].split(b'\0')[0]
                      .decode())
    out = {}
    for i in range(u32(syms['zapos_reach_nr_orders'])):
        name, kind, s, p, site = struct.unpack_from(
            '<IHHII', data, syms['zapos_reach_orders'] + 16 * i)
        sname, order = None, None
        if s != 0xffff:
            sname, _, order = struct.unpack_from(
                '<IHH', data, syms['zapos_reach_sets'] + 8 * s)
            sname = st(sname)
        out[(st(name), reach.KINDS[kind])] = (sname, order, st(p), st(site))
    return out


def main():
    root = tempfile.mkdtemp(prefix='zapos-reach-test.')
    try:
        build(root)
        empty = os.path.join(root, 'none.txt')
        open(empty, 'w').close()
        g = reach.Graph([root + '/' + f[:-2] + '.ci' for f in TOY
                         if f.endswith('.c')], root, indirect=empty,
                        config=CONFIG)
        P, A, I = reach.F_PROTECTED, reach.F_ACT, reach.F_INDIRECT
        q = g.query('oqueue_replaceable_direct')
        expect(q['flags'] & P and q['witness'] ==
               ('toy_runq', ['oqueue_replaceable_direct', 'runq_add']),
               'direct writer refused, witness direct -> runq_add')
        q = g.query('oqueue_replaceable_indirect')
        expect(q['flags'] & P and q['witness'][1] ==
               ['oqueue_replaceable_indirect', 'runq_middle', 'runq_add'],
               'caller of a caller of a writer (other TU) refused')
        q = g.query('oqueue_replaceable_recon')
        expect(not q['flags'] & P and q['sets'] == ['toy_lru'],
               'writer of a reconstructible set only: allowed, sets toy_lru '
               '(inlined writer found)')
        expect(g.query('lru_put')['sets'] == ['toy_lru'],
               'inlined writer without calls found by name in its caller')
        q = g.query('oqueue_replaceable_free')
        expect(q['flags'] == 0 and q['sets'] == [],
               'non-reaching function allowed (kfree is cut)')
        q = g.query('oqueue_replaceable_place')
        expect(q['flags'] & A and not q['flags'] & P and
               q['sets'] == ['toy_runq'],
               'replaceable of actions allowed, its sets still listed')
        expect(flags(g, 'place') & P,
               'the action applier (the replaceable\'s caller) reaches it')
        expect(flags(g, 'oqueue_replaceable_nested') & P,
               'a nested replaceable\'s static call is followed to its default')
        q = g.query('oqueue_replaceable_drv')
        expect(q['flags'] & P and q['sets'] == ['default_drivers'],
               'a drivers/ write is protected by default')
        q = g.query('oqueue_replaceable_libxa')
        expect(q['flags'] == 0, 'a lib/ data-structure library is not')
        q = g.query('oqueue_replaceable_hook')
        hook = 'mm/pol.c:%d' % (TOY['mm/pol.c'].split('\n').index(
            '\to->hook(x);') + 1)
        expect(q['flags'] & I and q['flags'] & P and q['unresolved_only'] and
               q['witness'] == (reach.UNRESOLVED_SET,
                                ['oqueue_replaceable_hook']) and
               q['site'] == hook,
               'an unresolved indirect call fails closed: refused, the '
               'site at the end of the witness')
        q = g.query('oqueue_replaceable_sct')
        expect(q['flags'] & P and q['witness'][0] == reach.UNRESOLVED_SET and
               q['site'].endswith('(__SCT__toy_hook)'),
               'so does an unresolved static call')
        g2 = graph(root, rules_file(root, 'mm/pol.c:* ops:hook\n'))
        q = g2.query('oqueue_replaceable_hook')
        expect(q['flags'] & P and not q['flags'] & I and
               q['witness'][1][-2:] == ['hook_bad', 'runq_add'],
               'indirect.txt ops:<member> resolves it by type, and the '
               'targets are followed')
        robust = ('mm/pol.c:oqueue_replaceable_hook:->hook -\n'
                  'mm/pol.c:oqueue_replaceable_sct:__SCT__toy_hook -\n')
        g3 = graph(root, rules_file(root, robust))
        expect(not flags(g3, 'oqueue_replaceable_hook') and
               not flags(g3, 'oqueue_replaceable_sct') and
               not [w for w in g3.warnings if 'indirect.txt' in w],
               'a site reviewed "-" by <file>:<function>:<callee> is '
               'allowed (indirect and static calls)')
        g4 = graph(root, rules_file(root, 'mm/pol.c:oqueue_replaceable_hook:'
                                    '->hook hook_bad\n'))
        q = g4.query('oqueue_replaceable_hook')
        expect(q['flags'] & P and q['witness'][0] == 'toy_runq' and
               not q['flags'] & I,
               'a <file>:<function>:<callee> entry\'s targets are followed')
        expect(g.query('no_such_function') is None, 'unknown function')

        q = g.query('q_hot')
        expect(q['flags'] & P and q['witness'] == ('toy_q', ['q_hot']),
               'a header-only writer inlined into its caller: the caller '
               'writes its set')
        q = g.query('q_cold')
        expect(q['flags'] & P and q['witness'] == ('toy_q',
                                                   ['q_cold', 'q_push']),
               'a caller of its out-of-line copy reaches it by the edge')
        q = g.query('q_chain')
        expect(q['flags'] & P and q['sets'] == ['toy_q', 'toy_qr'] and
               q['witness'] == ('toy_q', ['q_chain']),
               'a chain of inline writers (q_wrap -> q_reset -> q_push)')
        q = g.query('q_macro')
        expect(q['flags'] & P and q['sets'] == ['toy_q'],
               'a macro around a header-only writer is a call of it')
        q = g.query('q_count')
        expect(not q['flags'] & P and q['sets'] == ['toy_qr'],
               'a macro tagged ZAPOS_WRITES_INLINE is a writer')
        q = g.query('q_comment')
        expect(q['flags'] == 0 and q['sets'] == [],
               'a mention in a comment or a string is not a call')
        q = g.query('q_config')
        expect(q['flags'] == 0 and q['sets'] == [],
               'a call in an #ifdef branch the configuration excludes is '
               'not a call')

        # The order rule.
        q = g.query('oqueue_replaceable_queue')
        expect(q['flags'] & P and q['witness'] ==
               ('toy_fifo', ['oqueue_replaceable_queue', 'fifo_push']) and
               g.describe('toy_fifo') == 'SEMANTICORDER set toy_fifo (cache)',
               'a replacement of a SEMANTICORDER cache\'s writer is refused')
        q = g.query('oqueue_replaceable_sorted')
        expect(not q['flags'] & P and q['sets'] == ['toy_sorted'] and
               g.label('toy_sorted') == 'toy_sorted(R,D)',
               'one of a DERIVED set\'s writer is allowed')
        ov = lambda k, n: g.order_verdict(k, n)
        v = ov('rewrite', 'queue')
        expect(v['set'] == 'toy_fifo' and
               v['path'] == ['oqueue_replaceable_queue', 'fifo_push'] and
               g.order_text(v) == 'reaches SEMANTICORDER set toy_fifo '
               '(cache): oqueue_replaceable_queue -> fifo_push',
               'an arg-rewriter of it is refused, with the set and path')
        expect(ov('rewrite', 'direct')['set'] is None and
               ov('rewrite', 'sorted')['set'] is None,
               'an arg-rewriter that reaches a protected FREE set or a '
               'DERIVED set is allowed')
        v = ov('rewrite', 'win')
        expect(v['set'] == 'toy_fifo' and v['path'] == ['win_fn',
                                                        'fifo_push'],
               'an arg-rewritable made under another name is judged by '
               'its function')
        v = ov('rewrite', 'plug')
        q = g.query('plug_fn')
        expect(v['set'] is None and q['flags'] == 0 and
               q['sets'] == ['toy_sorted'],
               'a SEMANTICORDER or protected set reached only through the '
               'cut set (io_schedule) refuses neither an arg-rewriter nor a '
               'replacement')
        v = ov('rewrite', 'hook')
        expect(v['set'] == reach.UNRESOLVED_SET and v['site'] == hook,
               'an arg-rewriter that reaches an unresolved call fails '
               'closed')
        v = ov('action', 'tail')
        expect(v['set'] == 'toy_fifo' and v['path'] ==
               ['oqueue_replaceable_tail', 'oqueue_apply_tail', 'fifo_push']
               and g.query('oqueue_replaceable_tail')['sets'] == ['toy_fifo'],
               'an action whose applier writes it is refused, through the '
               'applier, whose sets the default\'s region holds')
        expect(ov('action', 'place')['set'] is None and
               ov('rewrite', 'no_such') is None,
               'an action that reaches a protected FREE set is allowed; an '
               'unknown arg-rewritable has no verdict')
        expect(('rewrite', 'win') in g.order_names() and
               ('action', 'tail') in g.order_names() and
               ('action', 'queue') not in g.order_names(),
               'the order rule judges every arg-rewritable and action')
        allow = os.path.join(root, 'order-allow.txt')
        with open(allow, 'w') as fh:
            fh.write('action tail toy_fifo  # reviewed\nrewrite win\n')
        ga = reach.Graph([root + '/' + f[:-2] + '.ci' for f in TOY
                          if f.endswith('.c')], root, indirect=empty,
                         config=CONFIG, order_allow=allow)
        v = ga.order_verdict('action', 'tail')
        expect(v['set'] is None and v['allowed'] == ['toy_fifo'] and
               ga.order_verdict('rewrite', 'tail')['set'] == 'toy_fifo' and
               'order-allow.txt: bad line rewrite win' in ga.warnings,
               'order-allow.txt excuses its pair only; a bad line warns')

        # Init code: refused for the pseudo-set init_text, and neither a
        # row nor an order record in the table (the kernel refuses what
        # its table lacks).
        IN = reach.F_INIT
        q = g.query('oqueue_replaceable_boot_pick')
        expect(q['flags'] == P | IN and q['sets'] == [] and q['witness'] ==
               (reach.INIT_SET, ['oqueue_replaceable_boot_pick']) and
               g.query('boot_pick')['flags'] & IN,
               'a replaceable made in place from __init code is init code, '
               'its default (on the same line) too: refused')
        v, v2 = ov('rewrite', 'boot_pick'), ov('rewrite', 'early')
        expect(v['set'] == reach.INIT_SET and v2['set'] == reach.INIT_SET and
               g.order_text(v2) == 'is init code, not called after boot: '
               'early_fn' and not {('rewrite', 'boot_pick'),
                                   ('rewrite', 'early')} & set(g.order_names()),
               'an arg-rewriter of init code (a replaceable\'s, or an '
               'arg-rewritable in init text) is refused, with no order record')
        gh = reach.Graph([root + '/' + f[:-2] + '.ci' for f in TOY
                          if f.endswith('.c')], root, indirect=empty,
                         config=dict(CONFIG, CONFIG_MEMORY_HOTPLUG='y'))
        q = g.query('oqueue_replaceable_memonline')
        qh = gh.query('oqueue_replaceable_memonline')
        expect(q['flags'] & IN and not qh['flags'] & (P | IN) and
               qh['sets'] == ['toy_sorted'] and
               gh.query('boot_pick')['flags'] & IN,
               '__meminit is init code only without CONFIG_MEMORY_HOTPLUG')

        asm = os.path.join(root, 'table.S')
        reach.write_asm(g, asm)
        r = decode(asm, 'oqueue_replaceable_hook')
        expect(r and r['flags'] & P and r['wset'] == reach.UNRESOLVED_SET and
               r['site'] == hook,
               'table: unresolved row decodes with its site')
        r = decode(asm, 'oqueue_replaceable_indirect')
        expect(r and r['flags'] & P and r['wset'] == 'toy_runq' and
               r['path'] == ['oqueue_replaceable_indirect', 'runq_middle',
                             'runq_add'],
               'table: indirect writer row and witness path decode')
        r = decode(asm, 'oqueue_replaceable_place')
        expect(r and r['flags'] & A and not r['flags'] & P and
               r['sets'] == ['toy_runq'], 'table: action row decodes')
        r = decode(asm, 'oqueue_replaceable_free')
        expect(r and r['flags'] == 0 and r['sets'] == [],
               'table: non-reaching row decodes')
        rec = decode_orders(asm)
        expect(rec[('queue', 'rewrite')] ==
               ('toy_fifo', reach.ORDER_ID['S'],
                'oqueue_replaceable_queue -> fifo_push', None) and
               rec[('tail', 'action')][0] == 'toy_fifo' and
               rec[('hook', 'rewrite')][0] == reach.UNRESOLVED_SET and
               rec[('hook', 'rewrite')][3] == hook and
               rec[('direct', 'rewrite')] == (None, None, None, None) and
               ('place', 'action') in rec and ('win', 'rewrite') in rec and
               list(rec) == sorted(rec, key=lambda x: (
                   x[0], reach.KINDS.index(x[1]))),
               'table: order records decode, sorted by name and kind')
        expect(decode(asm, 'oqueue_replaceable_boot_pick') is None and
               decode(asm, 'oqueue_replaceable_memonline') is None and
               not {('boot_pick', 'rewrite'), ('early', 'rewrite')} & set(rec),
               'table: init code has no row and no order record')

        ci = [os.path.join(root, d) for d in ('kernel', 'mm', 'drivers', 'lib')]
        chk = os.path.join(HERE, 'check-reach.py')
        run = lambda *a: subprocess.run([sys.executable, chk, '--srctree', root]
                                        + list(a) + ci, capture_output=True,
                                        text=True)
        p = run('-c', 'indirect')
        expect(p.returncode == 1 and 'REFUSED' in p.stdout and
               'runq_middle -> runq_add' in p.stdout,
               'check-reach.py refuses the indirect writer')
        p = run('-c', 'free', '-c', 'place', '-f', 'lru_put')
        expect(p.returncode == 0 and 'replaceable place: ACTION' in p.stdout
               and '    arg-rewriter: ALLOWED' in p.stdout,
               'check-reach.py allows the others: ' + p.stdout.strip())
        p = run('-c', 'tail', '-c', 'sorted', '-r', 'win')
        expect(p.returncode == 1 and 'replaceable tail: REFUSED; sets: '
               'toy_fifo(C,S)' in p.stdout and 'reaches SEMANTICORDER set '
               'toy_fifo (cache): oqueue_replaceable_tail -> '
               'oqueue_apply_tail -> fifo_push' in p.stdout and
               'replaceable sorted: ALLOWED; sets: toy_sorted(R,D)'
               in p.stdout and 'arg-rewritable win: REFUSED, reaches '
               'SEMANTICORDER set toy_fifo (cache): win_fn -> fifo_push'
               in p.stdout,
               'check-reach.py: an action, a DERIVED writer and an '
               'arg-rewritable, with orders: ' + p.stdout.strip())
        p = run('-c', 'boot_pick', '-r', 'early')
        expect(p.returncode == 1 and 'replaceable boot_pick: REFUSED; sets: -'
               '\n    is init code, not called after boot: '
               'oqueue_replaceable_boot_pick\n    arg-rewriter: REFUSED, is '
               'init code, not called after boot: boot_pick' in p.stdout and
               'arg-rewritable early: REFUSED, is init code, not called after '
               'boot: early_fn' in p.stdout,
               'check-reach.py refuses init code: ' + p.stdout.strip())
        p = run('-c', 'hook', '--why-refused')
        expect(p.returncode == 1 and 'unresolved indirect call at %s' % hook
               in p.stdout and
               'replaceables without the fail-closed rule: REFUSED 7, '
               'ALLOWED 7, ACTION 1' in p.stdout and
               'replaceables with it: REFUSED 9, ALLOWED 5, ACTION 1'
               in p.stdout and 'arg-rewritable hook: reaches an unresolved '
               'indirect call at %s' % hook in p.stdout and
               'arg-rewritable queue: reaches SEMANTICORDER' in p.stdout and
               'replaceable hook: 1 sites\n    %s in '
               'oqueue_replaceable_hook' % hook in p.stdout,
               'check-reach.py --why-refused: the counts and the queue: '
               + p.stdout.strip())

        # Lines moved: a <file>:<function>:<callee> entry still matches, a
        # <file>:<line> entry is stale, warned about, and its site fails
        # closed again.
        root2 = os.path.join(root, 'moved')
        build(root2, shift=3)
        g5 = graph(root2, rules_file(root2, robust + hook + ' -\n'))
        expect(not flags(g5, 'oqueue_replaceable_hook'),
               'a <file>:<function>:<callee> entry survives a line shift')
        g6 = graph(root2, rules_file(root2, hook + ' -\n'))
        expect(flags(g6, 'oqueue_replaceable_hook') & P and
               'indirect.txt: no indirect or static call at %s' % hook
               in g6.warnings,
               'a stale <file>:<line> entry warns, its site fails closed')
    finally:
        shutil.rmtree(root)
    print('%d failed' % len(FAILED))
    return 1 if FAILED else 0


if __name__ == '__main__':
    sys.exit(main())
