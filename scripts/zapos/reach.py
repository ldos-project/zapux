#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""
ZAPOS reachability: for every function of the compiled kernel, the ZAPOS sets
it writes directly or indirectly (its region), and whether an eBPF replacement
may replace it. See Documentation/trace/oqueue.rst, "ZAPOS tags".

    scripts/zapos/reach.py [--srctree DIR] [--config AUTO.CONF] [--asm OUT.S]
                          [--stats] [-v] CI...

CI are GCC -fcallgraph-info (.ci) files, or files listing objects (one .o
per line, as `ar t vmlinux.a` prints), or directories searched for .ci
files. --asm writes the table kernel/zapos/reach.c reads; link-vmlinux.sh
runs this with CONFIG_ZAPOS_REACH. --config is the build's
include/config/auto.conf (default: the one in the build directory of the
first CI argument that has one). scripts/zapos/check-reach.py queries the
same analysis for single functions.

The analysis:

 * Graph: one node per function as compiled (after inlining). A static
   function is "file:name", GCC clones (.part.N, .isra.N, .constprop.N,
   .cold) are separate nodes that the table merges under the plain name.
   Edges are direct calls, labelled with the source location of the call.

 * Direct writes. A function writes set S if
     - it is tagged ZAPOS_WRITES(S, fn) (its node, by name and file), or
       fn is a header-only writer, ZAPOS_WRITES_INLINE(S, fn) in the header
       that defines it (a static inline function or a macro; no record),
     - a call edge out of it is located inside fn's body (fn was inlined
       into it), or
     - it inlined fn (below);
   and it writes the default-protected pseudo-set default_<dir> if it is
   defined in a .c file under drivers/, sound/, arch/, crypto/ or lib/
   (not one of the data-structure libraries, LIBRARY_FILES, whose writes
   belong to their callers) and calls a collection or allocator primitive
   (PRIMITIVES), or a call edge to a primitive is located in such a file.

 * Inlined writers, from the source call graph: every call by name
   (comments and strings stripped, #if/#ifdef branches the configuration
   excludes skipped, ops->fn() and s.fn() not calls) in the body of every
   compiled function (from its node's location) and of every function and
   macro, with no node, of the compiled files and the headers they include.
   A macro is transparent: using it calls what its body names. For each
   call of writer W by function C: if C's node has no edge to W, W was
   inlined (or has no out-of-line copy) and C writes W's sets; C then
   carries them to its own callers, which write them if they have no edge
   to C nor to W, transitively (chains of inline functions; a function
   with no node always carries). Where an edge exists, the walk follows
   it instead. A name defined only in .c files is called only from those
   files; a cut-set writer is carried only into the cut set.

 * Cut set (scripts/zapos/barriers.txt): the walk does not enter
   infrastructure whose effect is not part of the operation a replaceable
   function decides (oqueue instrumentation, RCU, printk/WARN and other
   reporting, slab and page allocation, wakeups, sleeping for I/O and the
   block plug flush, timer arming, signal delivery, lock waiters, deferred
   work), nor init code, tracepoint probes (__traceiter_*,
   __SCT__tp_func_*), or the scheduler static calls (__SCT__cond_resched,
   __SCT__might_resched, ...). The order rule walks the same graph: it
   judges what the arguments or the action influence directly, not a set
   such infrastructure writes on the way.

 * Init code: a function whose definition is marked __init or __exit, or
   __meminit when the configuration has no CONFIG_MEMORY_HOTPLUG (else
   memory onlining calls it at run time; without a configuration it is
   run-time code), is never called after boot, when replacements and
   arg-rewriters attach. It has no row in the table and no order record,
   so the kernel refuses an eBPF replacement or arg-rewriter of it ("not
   in the reachability table"); a replaceable made in place from one has
   its default on the same line and is init code too. Graph.query() and
   Graph.order_verdict() answer for it with the pseudo-set init_text.

 * Calls through oqueue static calls (__SCT__oqueue_replace_<c>) are
   followed to the replaceable's default oqueue_replaceable_<c>: the default
   runs whenever no replacement is attached.

 * Indirect calls (__indirect_call) and static calls (__SCT__*, other than
   the oqueue and scheduler ones and the cut set) are followed where they
   are resolved: scripts/zapos/indirect.txt maps a call site to its
   targets, by name or by "ops:<member>", every function a designated
   initialiser ".<member> = fn" names in the compiled sources (resolution
   by type, as the sched_class methods), or marks it reviewed ("-": it
   calls nothing that writes a ZAPOS set). A site is keyed by
   "<file>:<function>:<callee>", the function whose body holds the call
   (by the source text) and the called expression's tokens on the call's
   line ("->enqueue_task", "static_call(pv_sched_clock"), which survives
   line moves; or by "<file>:<line>" or "<file>:*". A site at an OQUEUE_*,
   ZAPOS_REPLACE* or ZAPOS_ARG_REWRITABLE_* macro line or in an oqueue
   header is a call into policy code (a guard, observer or arg-rewriter),
   which cannot write kernel state, and is not followed. Every other
   indirect or static call site is unresolved, and fails closed: the
   function holding it writes the protected pseudo-set unresolved_indirect
   (a write behind it cannot be ruled out) and is marked INDIRECT;
   check-reach.py lists the sites.

 * Replaceables of actions (ZAPOS_REPLACEABLE_*_ACT): the replaced function
   is oqueue_replaceable_<c>, but an eBPF replacement only returns an action,
   which default code (oqueue_apply_<c>()) applies. So such a default is
   never marked as reaching a protected set; its sets are still listed (a
   policy chose how they were written, for recovery). The applier is
   always inline and has no node: the default gets an edge to a node for
   it, oqueue_apply_<c>, whose calls are read from its source (through the
   inline functions and macros it calls; a call of the body of replaceable
   <d>, __oqueue_replaceable_body_<d>, is a call of oqueue_replaceable_<d>),
   so the default's region holds what applying any action writes. A plain
   replaceable that only returns a decision does not reach the write its
   caller makes.

 * The region of f is every set written by a function reachable from f;
   f reaches a refused set if its region holds a set declared
   ZAPOS_PROTECTED/_VAR, a set declared ZAPOS_ORDER_SEMANTICORDER (any
   class: no policy may influence its order), a set ZAPOS_WRITES names but
   nothing declares (conservative), a default_<dir> pseudo-set or
   unresolved_indirect. The witness is a shortest call path to a direct
   writer of one, preferring a real set: unresolved_indirect is the
   witness only of a region that writes no other refused set.

 * The order rule, for what a policy influences without replacing the
   write: an eBPF arg-rewriter of arg-rewritable <m>, whose rewritten
   arguments flow into the function <m> (or the function an
   ZAPOS_ARG_REWRITABLE_FN_AS() names) and, for a replaceable, into its
   default; and the action of a replaceable of actions <c>, which its
   default and applier consume. Either may reach protected, FREE and
   DERIVED sets (the bodies still make the writes; a policy may reorder
   FREE and DERIVED sets, and recovery re-sorts DERIVED ones), but not a
   SEMANTICORDER set, nor an unresolved call (fails closed), unless
   scripts/zapos/order-allow.txt lists the pair ("rewrite <m> <set>",
   "action <c> <set>"; reviewed exceptions). The table has one record per
   arg-rewritable and per replaceable of actions built into vmlinux, with
   the set refused and a shortest path to its writer.
"""
import bisect
import collections
import glob
import operator
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

DEFAULT_PROTECTED_DIRS = ('drivers', 'sound', 'arch', 'crypto', 'lib')
DEFAULT_SET = 'default_%s'
# The pseudo-set an unresolved indirect or static call site writes.
UNRESOLVED_SET = 'unresolved_indirect'

# Data-structure libraries: their writes are made on behalf of their callers,
# which the tags (or the default-protected rule) account for.
LIBRARY_FILES = {
    'lib/xarray.c', 'lib/radix-tree.c', 'lib/idr.c', 'lib/maple_tree.c',
    'lib/rbtree.c', 'lib/llist.c', 'lib/plist.c', 'lib/kfifo.c',
    'lib/sbitmap.c', 'lib/bitmap.c', 'lib/min_heap.c', 'lib/list_sort.c',
    'lib/list_debug.c', 'lib/timerqueue.c', 'lib/interval_tree.c',
    'lib/btree.c', 'lib/find_bit.c', 'lib/bitmap-str.c',
}

# Collection and allocator primitives (the write sites of the kernel's
# collections and allocators).
PRIMITIVES = set('''
list_add list_add_tail list_del list_del_init list_del_rcu list_del_init_careful
list_replace list_replace_init list_move list_move_tail list_bulk_move_tail
list_splice list_splice_init list_splice_tail list_splice_tail_init
list_splice_rcu list_add_rcu list_add_tail_rcu list_rotate_left
list_rotate_to_front list_cut_position list_swap __list_add __list_del
__list_del_entry __list_add_rcu hlist_add_head hlist_add_before
hlist_add_behind hlist_add_fake hlist_del hlist_del_init hlist_del_rcu
hlist_del_init_rcu hlist_add_head_rcu hlist_add_tail_rcu hlist_add_before_rcu
hlist_add_behind_rcu hlist_replace_rcu hlist_move_list __hlist_del
hlist_nulls_add_head hlist_nulls_del hlist_nulls_add_head_rcu
hlist_nulls_del_rcu hlist_bl_add_head hlist_bl_del rb_insert_color rb_erase
rb_link_node rb_link_node_rcu rb_replace_node rb_add rb_add_cached rb_find_add
rb_find_add_cached rb_erase_cached rb_insert_color_cached
rb_replace_node_cached rb_add_augmented_cached rb_insert_augmented
rb_erase_augmented xa_store xa_store_range xa_erase xa_cmpxchg xa_insert
xa_alloc xa_alloc_cyclic xa_set_mark xa_clear_mark __xa_store __xa_erase
__xa_cmpxchg __xa_insert __xa_alloc __xa_set_mark __xa_clear_mark xas_store
xas_set_mark xas_clear_mark xas_init_marks xas_split xas_split_alloc
xas_create_range xas_destroy idr_alloc idr_alloc_u32 idr_alloc_cyclic
idr_remove idr_replace ida_alloc ida_alloc_range ida_alloc_min ida_alloc_max
ida_free ida_destroy radix_tree_insert radix_tree_delete
radix_tree_delete_item radix_tree_replace_slot radix_tree_tag_set
radix_tree_tag_clear mas_store mas_store_gfp mas_store_prealloc mas_erase
mas_insert mtree_store mtree_store_range mtree_insert mtree_insert_range
mtree_erase mtree_alloc_range mtree_alloc_cyclic llist_add llist_add_batch
llist_del_all llist_del_first plist_add plist_del plist_requeue hash_add
hash_add_rcu hash_del hash_del_rcu kfifo_in kfifo_put kfifo_out kfifo_get
kfifo_reset sbitmap_set_bit sbitmap_clear_bit sbitmap_get sbitmap_queue_clear
sbitmap_queue_get bitmap_set bitmap_clear bitmap_zero bitmap_fill __bitmap_set
__bitmap_clear min_heap_push min_heap_pop min_heap_del kmem_cache_alloc
kmem_cache_alloc_noprof kmem_cache_alloc_lru kmem_cache_free
kmem_cache_alloc_bulk kmem_cache_free_bulk kmem_cache_create
kmem_cache_destroy __free_pages free_pages __free_page alloc_pages
alloc_pages_noprof __alloc_pages __alloc_pages_noprof
'''.split())

# Cut by prefix: tracepoint iterators and static calls, which call probes.
CUT_PREFIXES = ('__traceiter_', '__SCT__tp_func_')
SCT_REPLACE = '__SCT__oqueue_replace_'
REPLACEABLE_DEFAULT = 'oqueue_replaceable_'
INDIRECT = '__indirect_call'
INIT_RE = re.compile(r'\b__(?:init|exit)\b')
MEMINIT_RE = re.compile(r'\b__meminit\b')
# The pseudo-set of the verdicts on init code (no table entry).
INIT_SET = 'init_text'
# Indirect sites that call policy code: macro lines and oqueue headers.
POLICY_SITE_RE = re.compile(r'\b(?:OQUEUE_[A-Z_]+|ZAPOS_(?:REPLACE|'
                            r'ARG_REWRITABLE)\w*)\s*\(')
POLICY_HEADER_RE = re.compile(r'^include/linux/oqueue[\w-]*\.h$')
# Files whose macro definitions would look like tags.
TAG_DEF_FILES = {'include/linux/zapos.h', 'include/linux/zapos_reach.h'}

F_PROTECTED = 1		# reaches a refused set: protected or SEMANTICORDER
F_ACT = 2		# default of a replaceable of actions
F_INDIRECT = 4		# its region has an unresolved indirect call
F_DIRECT = 8		# writes a refused set itself
F_INIT = 16		# init code: refused, not in the table (query() only)

# ZAPOS_ORDER_* modes, as letters, and their table ids.
ORDER = {'FREE': 'F', 'DERIVED': 'D', 'SEMANTICORDER': 'S'}
ORDER_ID = {'F': 0, 'D': 1, 'S': 2}
ORDER_RE = re.compile(r'\bZAPOS_ORDER_(FREE|DERIVED|SEMANTICORDER)\b')
CLS_NAME = {'P': 'protected', 'R': 'reconstructible', 'C': 'cache'}
# The kinds of the order rule (table ids: their index): an arg-rewriter of
# an arg-rewritable, the action of a replaceable of actions.
KINDS = ('rewrite', 'action')
APPLY = 'oqueue_apply_'
BODY = '__oqueue_replaceable_body_'
# ZAPOS_ARG_REWRITABLE_FN[_VOID](storage, fn, ...) and
# ZAPOS_ARG_REWRITABLE_FN[_VOID]_AS(storage, fn, name, ...).
REWRITABLE_RE = re.compile(
    r'\bZAPOS_ARG_REWRITABLE_FN(?:_VOID)?(?:'
    r'_AS\s*\(\s*[\w ]*,\s*(\w+)\s*,\s*(\w+)|\s*\(\s*[\w ]*,\s*(\w+))')

NODE_RE = re.compile(r'node: \{ title: "([^"]+)" label: "([^"\\]+)'
                     r'(?:\\n([^"]+):(\d+):\d+)?[^"]*"( shape)?')
EDGE_RE = re.compile(r'edge: \{ sourcename: "([^"]+)" targetname: "([^"]+)"'
                     r' label: "([^"]+):(\d+):\d+"')
WRITES_RE = re.compile(r'\bZAPOS_WRITES\s*\(\s*(\w+)\s*,\s*(\w+)\s*\)')
WRITES_INLINE_RE = re.compile(r'\bZAPOS_WRITES_INLINE\s*\(\s*(\w+)\s*,\s*(\w+)'
                              r'\s*\)')
SET_RE = re.compile(r'\bZAPOS_(PROTECTED|RECONSTRUCTIBLE|CACHE)(?:_VAR)?'
                    r'\s*\(\s*(\w+)\s*,')
ACT_RE = re.compile(r'\bZAPOS_REPLACEABLE_(?:FN_ACT\s*\(\s*[\w ]*,|'
                    r'(?!FN_)\w*ACT\s*\()\s*(\w+)')
# Replaceables made in place, whose default holds the function's body:
# FN_AS/FN_VOID_AS(storage, fn, c); FN/FN_VOID/FN_ATTRS/FN_VOID_ATTRS/
# FN_ACT(storage, fn); INLINE/INLINE_VOID/ALWAYS_INLINE_ACT(fn).
INPLACE_RE = re.compile(r'\bZAPOS_REPLACEABLE_(?:'
                        r'FN(?:_VOID)?_AS\s*\(\s*[\w ]*,\s*(\w+)\s*,\s*(\w+)|'
                        r'FN(?:_VOID)?(?:_ATTRS|_ACT)?\s*\(\s*[\w ]*,\s*(\w+)|'
                        r'(?:INLINE(?:_VOID)?|ALWAYS_INLINE_ACT)\s*\(\s*(\w+))')
OPS_RE = re.compile(r'\.\s*(\w+)\s*=\s*&?\s*(\w+)\s*[,}\n]')
# The source call graph: calls by name (an identifier and a parenthesis,
# not a member: ops->fn(), s.fn()), the names a macro's body uses, and
# #include lines (read before strip_c).
CALL_RE = re.compile(r'(?<![.>\w])([A-Za-z_]\w*)\s*\(')
IDENT_RE = re.compile(r'(?<![.>\w])[A-Za-z_]\w*')
# Tokens of a call expression, for indirect.txt's "<callee>" keys.
TOKEN_RE = re.compile(r'->|\w+|\S')
INCLUDE_RE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*([<"])([^>"\n]+)[>"]',
                        re.M)
PP_RE = re.compile(r'^[ \t]*#(?:[^\n\\]|\\[\s\S])*', re.M)
DEFINE_RE = re.compile(r'#[ \t]*define[ \t]+(\w+)(\([^)]*\))?')
BRACE_RE = re.compile(r'[{}]')
# Names before a parenthesis in a function's head that are not its name.
NOT_FN_RE = re.compile(r'(?:__attribute(?:__)?|__asm__|asm|typeof|__typeof__|'
                       r'__typeof|sizeof|__(?:acquire|release|must_hold|cond_'
                       r'|printf|scanf|aligned|section|alias|alloc_size|'
                       r'assume_aligned|diagnose_as|counted_by|guarded_by|'
                       r'pt_guarded_by)\w*)$')
UPPER_RE = re.compile(r'[A-Z0-9_]+$')
# Not names of functions or macros the source call graph links (compiler.h
# even defines if() for branch profiling).
C_KEYWORDS = frozenset('''
if else for while do switch case default return goto break continue sizeof
typeof __typeof__ __typeof _Generic _Static_assert static_assert asm __asm__
__asm volatile __volatile__ defined int char short long signed unsigned void
float double _Bool bool struct union enum const static extern inline
__inline__ __inline register auto __attribute__ __attribute __builtin_expect
'''.split())
CLS = {'PROTECTED': 'P', 'RECONSTRUCTIBLE': 'R', 'CACHE': 'C'}
CLS_ID = {'P': 0, 'R': 1, 'C': 2}


def short(title):
    return title.rsplit(':', 1)[-1]


def base(title):
    return short(title).split('.')[0]


STRIP_RE = re.compile(r'/\*[\s\S]*?(?:\*/|\Z)|//[^\n]*|'
                      r'"(?:\\[\s\S]|[^"\\\n])*"?|\'(?:\\[\s\S]|[^\'\\\n])*\'?')
NONNL_RE = re.compile(r'[^\n]')


def _blank(m):
    s = m.group()
    c = s[0]
    if c == '/':
        return NONNL_RE.sub(' ', s) if '\n' in s else ' ' * len(s)
    # A literal ends at its closing quote, or unterminated at a newline.
    k = len(s) - 2
    while k > 0 and s[k] == '\\':
        k -= 1
    closed = len(s) > 1 and s[-1] == c and (len(s) - 2 - k) % 2 == 0
    inner = s[1:-1] if closed else s[1:]
    inner = NONNL_RE.sub(' ', inner) if '\n' in inner else ' ' * len(inner)
    return c + inner + (c if closed else '')


def strip_c(text):
    """Blank comments and string/char literal contents, keep newlines."""
    return STRIP_RE.sub(_blank, text)


def _sublist(xs, ys):
    """Whether @ys occurs in a row in @xs."""
    n = len(ys)
    return any(xs[i:i + n] == ys for i in range(len(xs) - n + 1))


def _fn_name(head):
    """The name a function definition's head (the text from the previous
    declaration to its '{') declares; None if it is not a function's."""
    h = head.rstrip()
    if '=' in h or not h or not (h[-1] == ')' or h[-1].isalnum() or
                                 h[-1] == '_'):
        return None
    # The last name before a parenthesis at depth 0 that is not an
    # attribute: what precedes it is the type or an earlier macro call.
    name = None
    for m in CALL_RE.finditer(h):
        n = m.group(1)
        if (not NOT_FN_RE.match(n) and
                h.count('(', 0, m.start()) == h.count(')', 0, m.start())):
            name = n
    # A macro that defines a function (SYSCALL_DEFINE3(name, ...)) hides
    # its name; the compiled node holds it.
    return None if name is None or UPPER_RE.match(name) else name


# ---- preprocessor conditionals, against the build's configuration ----

COND_RE = re.compile(r'^[ \t]*#[ \t]*(if|ifdef|ifndef|elif|elifdef|elifndef|'
                     r'else|endif)\b((?:[^\n\\]|\\[\s\S])*)', re.M)
CTOK_RE = re.compile(r'\s*(?:(0[xX][0-9a-fA-F]+|\d+)[uUlL]*|(\w+)|'
                     r'(\|\||&&|==|!=|<=|>=|[!()<>+\-*/%,]))')
KCONFIG_FN = ('IS_ENABLED', 'IS_BUILTIN', 'IS_MODULE', 'IS_REACHABLE')
COND_OPS = {'==': operator.eq, '!=': operator.ne, '<': operator.lt,
            '>': operator.gt, '<=': operator.le, '>=': operator.ge,
            '+': operator.add, '-': operator.sub, '*': operator.mul,
            '/': operator.floordiv, '%': operator.mod}


def read_config(path):
    """{CONFIG_X: 'y' | 'm' | value} of an include/config/auto.conf."""
    cfg = {}
    with open(path) as fh:
        for l in fh:
            if l.startswith('CONFIG_') and '=' in l:
                k, v = l.rstrip('\n').split('=', 1)
                cfg[k] = v
    return cfg


def find_config(args):
    """The auto.conf of the build directory a CI argument names."""
    for a in args:
        d = a if os.path.isdir(a) else os.path.dirname(os.path.abspath(a))
        p = os.path.join(d, 'include', 'config', 'auto.conf')
        if os.path.exists(p):
            return p
    return None


class _Cond:
    """Three-valued #if evaluation: 1, 0 or None (unknown: a macro that is
    not a CONFIG_ option, or an expression this does not parse)."""

    def __init__(self, cfg):
        self.cfg = cfg

    def defined(self, name):
        if not name.startswith('CONFIG_'):
            return None
        if name.endswith('_MODULE') and self.cfg.get(name[:-7]) == 'm':
            return 1
        v = self.cfg.get(name)
        return int(v is not None and v != 'm')

    def value(self, name):
        v = self.cfg.get(name)
        if v is None or v == 'm':
            return 0 if name.startswith('CONFIG_') else None
        if v == 'y':
            return 1
        try:
            return int(v, 0)
        except ValueError:
            return None

    def directive(self, kind, rest):
        if kind in ('ifdef', 'ifndef', 'elifdef', 'elifndef'):
            m = re.match(r'\s*(\w+)', rest)
            v = self.defined(m.group(1)) if m else None
            return 1 - v if v is not None and kind.endswith('ndef') else v
        self.toks, self.i = [], 0
        pos, rest = 0, rest.replace('\\\n', ' ').rstrip()
        try:
            while pos < len(rest):
                m = CTOK_RE.match(rest, pos)
                if not m or m.end() == pos:
                    return None
                self.toks.append(m.group(1) and ('n', int(m.group(1), 0)) or
                                 m.group(2) and ('id', m.group(2)) or
                                 ('op', m.group(3)))
                pos = m.end()
            v = self.binary(0)
        except (IndexError, ValueError):
            return None
        return None if self.i != len(self.toks) or v is None else int(bool(v))

    LEVELS = (('||',), ('&&',), ('==', '!='), ('<', '>', '<=', '>='),
              ('+', '-'), ('*', '/', '%'))

    def peek(self):
        return self.toks[self.i] if self.i < len(self.toks) else (None, None)

    def binary(self, level):
        if level == len(self.LEVELS):
            return self.unary()
        a = self.binary(level + 1)
        while self.peek() in [('op', o) for o in self.LEVELS[level]]:
            op = self.toks[self.i][1]
            self.i += 1
            b = self.binary(level + 1)
            if op == '||':
                a = 1 if a or b else (None if a is None or b is None else 0)
            elif op == '&&':
                a = (0 if a == 0 or b == 0 else
                     None if a is None or b is None else 1)
            elif a is None or b is None or (op in '/%' and not b):
                a = None
            else:
                a = int(COND_OPS[op](a, b))
        return a

    def unary(self):
        t, v = self.toks[self.i]
        self.i += 1
        if (t, v) in (('op', '!'), ('op', '-')):
            a = self.unary()
            return None if a is None else (int(not a) if v == '!' else -a)
        if (t, v) == ('op', '('):
            a = self.binary(0)
            if self.toks[self.i] != ('op', ')'):
                raise ValueError
            self.i += 1
            return a
        if t == 'n':
            return v
        if t != 'id':
            raise ValueError
        if v == 'defined':
            paren = self.peek() == ('op', '(')
            self.i += paren
            t2, name = self.toks[self.i]
            self.i += 1 + paren
            if t2 != 'id':
                raise ValueError
            return self.defined(name)
        if self.peek() == ('op', '('):
            # A function-like macro: IS_ENABLED(CONFIG_X) and friends are
            # known; any other is not.
            depth, j = 0, self.i
            while True:
                o = self.toks[j]
                depth += (o == ('op', '(')) - (o == ('op', ')'))
                j += 1
                if depth == 0:
                    break
            args = self.toks[self.i + 1:j - 1]
            self.i = j
            if v in KCONFIG_FN and len(args) == 1 and args[0][0] == 'id':
                c = self.cfg.get(args[0][1])
                return {'IS_ENABLED': int(c in ('y', 'm')),
                        'IS_BUILTIN': int(c == 'y'),
                        'IS_MODULE': int(c == 'm'),
                        'IS_REACHABLE': None if c == 'm' else int(c == 'y')}[v]
            return None
        return self.value(v)

    def blank(self, s):
        """@s with the lines of branches the configuration excludes blanked
        (an unknown condition keeps its branch)."""
        out, last, stack, active = [], 0, [], True
        for m in COND_RE.finditer(s):
            kind = m.group(1)
            if not active:
                out.append(NONNL_RE.sub(' ', s[last:m.start()]))
            else:
                out.append(s[last:m.start()])
            out.append(m.group())
            last = m.end()
            if kind in ('if', 'ifdef', 'ifndef'):
                v = self.directive(kind, m.group(2)) if active else 0
                stack.append((active, v == 1))
                active = active and v != 0
            elif not stack:
                continue
            elif kind == 'endif':
                active = stack.pop()[0]
            else:
                outer, taken = stack[-1]
                if kind == 'else':
                    active, taken = outer and not taken, True
                else:
                    v = (0 if taken or not outer else
                         self.directive(kind[2:] if kind != 'elif' else 'if',
                                        m.group(2)))
                    active, taken = outer and v != 0, taken or v == 1
                stack[-1] = (outer, taken)
        tail = s[last:]
        out.append(tail if active else NONNL_RE.sub(' ', tail))
        return ''.join(out)


class Sources:
    """Comment-stripped source files, relative to the source tree; an
    override maps a path to replacement text (a patch applied in memory).
    With the build's configuration, the source call graph (calls(),
    defs()) skips the branches of #if/#ifdef it excludes."""

    def __init__(self, srctree, overrides=None, config=None):
        self.srctree = os.path.realpath(srctree)
        self.overrides = overrides or {}
        self.cond = _Cond(config) if config is not None else None
        self.cache = {}
        self.ccache = {}
        self.relcache = {}
        self.inc = {}
        self.offs = {}
        self.defcache = {}
        self.spans = {}

    def rel(self, path):
        r = self.relcache.get(path)
        if r is None:
            if os.path.isabs(path):
                r = os.path.relpath(os.path.realpath(path), self.srctree)
                r = path if r.startswith('..') else r
            else:
                r = os.path.normpath(path)
            self.relcache[path] = r
        return r

    def text(self, f):
        if f not in self.cache:
            if f in self.overrides:
                raw = self.overrides[f]
            else:
                p = os.path.join(self.srctree, f)
                try:
                    with open(p, errors='replace') as fh:
                        raw = fh.read()
                except OSError:
                    raw = ''
            self.inc[f] = INCLUDE_RE.findall(raw) if '#' in raw else []
            s = strip_c(raw)
            self.cache[f] = (s, s.split('\n'))
        return self.cache[f]

    def includes(self, f):
        """[(quote, name)] of @f's #include lines."""
        self.text(f)
        return self.inc[f]

    def ctext(self, f):
        """text(@f) with the branches the configuration excludes blanked."""
        s = self.text(f)[0]
        if self.cond is None or '#' not in s:
            return s
        if f not in self.ccache:
            self.ccache[f] = self.cond.blank(s)
        return self.ccache[f]

    def _offsets(self, f):
        """The offset in text(@f) of the start of each line, and the end."""
        if f not in self.offs:
            off, o = [0], 0
            for l in self.lines(f):
                o += len(l) + 1
                off.append(o)
            self.offs[f] = off
        return self.offs[f]

    def calls(self, f, rng):
        """The names called in lines @rng of @f."""
        off = self._offsets(f)
        return set(CALL_RE.findall(self.ctext(f), off[rng[0] - 1],
                                   off[rng[1]])) - C_KEYWORDS

    def enclosing(self, f, line):
        """The name of the function whose body, by text (defs()), holds
        line @line of @f; None if none does."""
        self.defs(f)
        off = self._offsets(f)
        if not 0 < line < len(off):
            return None
        sp = self.spans[f]
        i = bisect.bisect_right(sp[0], off[line] - 1) - 1
        return sp[1][i][2] if i >= 0 and sp[1][i][1] >= off[line - 1] else None

    def has_tokens(self, f, line, toks):
        """Whether the tokens @toks occur in a row on line @line of @f, or
        end on it, begun on the line before (a call split across lines)."""
        L = self.lines(f)
        if not 0 < line <= len(L):
            return False
        here = TOKEN_RE.findall(L[line - 1])
        if _sublist(here, toks):
            return True
        if line < 2:
            return False
        prev = TOKEN_RE.findall(L[line - 2])
        both = prev + here
        n = len(toks)
        return any(both[i:i + n] == toks
                   for i in range(max(0, len(prev) - n + 1), len(prev)))

    def defs(self, f):
        """({function: names its bodies call}, {macro: names its bodies
        use}) of the definitions in @f, by text: a function is a '{' at
        file level after a head that names it; a '{' or '}' in column 0
        is at file level (resynchronising after #if branches that each
        open a body)."""
        if f in self.defcache:
            return self.defcache[f]
        s = self.ctext(f)
        funcs, macros, spans = {}, {}, []
        if '#' in s:
            for m in PP_RE.finditer(s):
                d = DEFINE_RE.match(s, m.start() + m.group().index('#'))
                if d:
                    used = set(IDENT_RE.findall(s, d.end(), m.end()))
                    if d.group(2):
                        used -= set(IDENT_RE.findall(d.group(2)))
                    macros.setdefault(d.group(1), set()).update(used)
            s = PP_RE.sub(lambda m: NONNL_RE.sub(' ', m.group()), s)
        depth, top, cur = 0, 0, None
        for m in BRACE_RE.finditer(s):
            p = m.start()
            col0 = p == 0 or s[p - 1] == '\n'
            if s[p] == '{':
                if depth and col0:
                    depth, cur = 0, None
                if depth == 0:
                    start = max(top, s.rfind(';', top, p) + 1)
                    name = _fn_name(s[start:p])
                    cur = (name, p, True) if name else None
                    if not name:
                        # A replaceable made in place: its function's
                        # body, named for enclosing() only, not taken as
                        # a function of the source call graph.
                        r = INPLACE_RE.search(s, start, p)
                        if r:
                            cur = (r.group(1) or r.group(3) or r.group(4),
                                   p, False)
                depth += 1
            elif depth:
                if col0:
                    depth = 1
                depth -= 1
                if depth == 0:
                    if cur:
                        if cur[2]:
                            funcs.setdefault(cur[0], set()).update(
                                CALL_RE.findall(s, cur[1], p))
                        spans.append((cur[1], p, cur[0]))
                    cur, top = None, p + 1
            else:
                top = p + 1
        funcs = {n: c - C_KEYWORDS for n, c in funcs.items()
                 if n not in C_KEYWORDS}
        macros = {n: c - C_KEYWORDS for n, c in macros.items()
                  if n not in C_KEYWORDS}
        self.defcache[f] = (funcs, macros)
        self.spans[f] = ([x[0] for x in spans], spans)
        return funcs, macros

    def lines(self, f):
        return self.text(f)[1]

    def body(self, f, line):
        """(first, last) lines of the function defined at @f:@line, from the
        declarator to its closing brace; None if a ';' at depth 0 comes
        first (a macro that defines a function without a body)."""
        L = self.lines(f)
        if not 0 < line <= len(L):
            return None
        depth = 0
        for i in range(line - 1, len(L)):
            for ch in L[i]:
                if ch == '{':
                    depth += 1
                elif ch == '}':
                    depth -= 1
                    if depth == 0:
                        return (line, i + 1)
                elif ch == ';' and depth == 0:
                    return None
        return None

    def body_text(self, f, rng):
        return '\n'.join(self.lines(f)[rng[0] - 1:rng[1]])

    def find_def(self, f, name):
        """The body range of the definition of @name in @f, by text."""
        pat = re.compile(r'^(?!\s)(?:(?:.*[\s*])?%s\s*\(|.*\b(?:OQUEUE_\w+|'
                         r'ZAPOS_(?:REPLACE|ARG_REWRITABLE)\w*)\('
                         r'(?:[\w ]*,\s*)?%s\s*,)' % (re.escape(name),
                                                      re.escape(name)))
        for i, s in enumerate(self.lines(f)):
            if pat.match(s):
                r = self.body(f, i + 1)
                if r:
                    return r
        return None


def ci_files(args):
    out = []
    for a in args:
        if os.path.isdir(a):
            out += glob.glob(os.path.join(a, '**', '*.ci'), recursive=True)
        elif a.endswith('.ci'):
            out.append(a)
        else:
            d = os.path.dirname(os.path.abspath(a))
            with open(a) as fh:
                for l in fh:
                    l = l.strip()
                    if l.endswith('.o'):
                        p = l if os.path.isabs(l) else os.path.join(d, l)
                        p = p[:-2] + '.ci'
                        if os.path.exists(p):
                            out.append(p)
    return sorted(set(out))


def read_list(path):
    out = []
    with open(path) as fh:
        for l in fh:
            l = l.split('#', 1)[0].strip()
            if l:
                out.append(l)
    return out


class Graph:
    def __init__(self, ci, srctree, overrides=None, barriers=None,
                 indirect=None, config=None, order_allow=None):
        """@config: the build's CONFIG_ options (read_config()), for the
        #if branches of the source call graph and whether __meminit is
        init code; None keeps every branch.
        @order_allow: the order rule's exceptions (default
        order-allow.txt)."""
        self.src = Sources(srctree, overrides, config)
        self.meminit = (config is not None and
                        config.get('CONFIG_MEMORY_HOTPLUG') != 'y')
        self.warnings = []
        self.defs = {}				# node -> (file, line)
        self.out = collections.defaultdict(list)  # node -> [(dst, f, ln)]
        self.files = set()
        self.normcache = {}
        for path in ci:
            self._load(path)
        self.barriers = set(read_list(barriers or
                                      os.path.join(HERE, 'barriers.txt')))
        self.scan = self._headers()
        self._scan_tags()
        self._indirect_rules(indirect or os.path.join(HERE, 'indirect.txt'))
        self._order_allow(order_allow or
                          os.path.join(HERE, 'order-allow.txt'))
        self._direct()
        self._edges()
        self._appliers()
        self._regions()

    def warn(self, msg):
        self.warnings.append(msg)

    # ---- input ----

    def _norm(self, title):
        r = self.normcache.get(title)
        if r is None:
            r = title
            if ':' in title:
                f, n = title.rsplit(':', 1)
                r = self.src.rel(f) + ':' + n
            self.normcache[title] = r
        return r

    def _load(self, path):
        with open(path, errors='replace') as fh:
            for l in fh:
                m = NODE_RE.match(l)
                if m:
                    if not m.group(5) and m.group(3):
                        f = self.src.rel(m.group(3))
                        self.defs[self._norm(m.group(1))] = (f, int(m.group(4)))
                        self.files.add(f)
                    continue
                m = EDGE_RE.match(l)
                if m:
                    f = self.src.rel(m.group(3))
                    self.files.add(f)
                    self.out[self._norm(m.group(1))].append(
                        (self._norm(m.group(2)), f, int(m.group(4))))

    def _headers(self):
        """The compiled files and every file they include, transitively
        (the include paths of the architectures compiled)."""
        arches = sorted({f.split('/')[1] for f in self.files
                         if f.startswith('arch/') and f.count('/') > 1})
        roots = ['arch/%s/include%s' % (a, u) for a in arches
                 for u in ('', '/uapi')] + ['include', 'include/uapi']
        found = {}

        def resolve(f, q, name):
            d = os.path.dirname(f) if q == '"' else None
            r = found.get((d, name), False)
            if r is False:
                cands = [x + '/' + name for x in roots]
                if d is not None:
                    cands.insert(0, os.path.normpath(os.path.join(d, name)))
                if name.startswith('asm/'):
                    cands.append('include/asm-generic/' + name[4:])
                r = next((c for c in cands if c in self.src.overrides or
                          os.path.isfile(os.path.join(self.src.srctree, c))),
                         None)
                found[(d, name)] = r
            return r

        seen = {f for f in self.files
                if not os.path.isabs(f) and f.endswith(('.c', '.h'))}
        work = list(seen)
        while work:
            f = work.pop()
            for q, name in self.src.includes(f):
                h = resolve(f, q, name)
                if h and h not in seen and h.endswith(('.c', '.h')):
                    seen.add(h)
                    work.append(h)
        return seen

    def _scan_tags(self):
        self.sets = {}				# name -> (cls, file, line)
        self.order = {}				# name -> 'F', 'D' or 'S'
        self.writes = collections.defaultdict(set)  # fn -> {(set, file)}
        self.act = set()			# replaceables of actions
        self.ops = collections.defaultdict(set)	# member -> {fn}
        self.body_of = {}			# replaceable -> its function
        self.rewritable = {}			# arg-rewritable -> its function
        for f in sorted(self.files):
            if f in TAG_DEF_FILES or not f.endswith(('.c', '.h')):
                continue
            text, lines = self.src.text(f)
            if 'ZAPOS_' in text:
                for m in SET_RE.finditer(text):
                    if self._in_define(lines, text, m.start()):
                        continue
                    ln = text.count('\n', 0, m.start()) + 1
                    old = self.sets.get(m.group(2))
                    if old and (old[1], old[2]) != (f, ln):
                        self.warn('set %s declared twice (%s:%d, %s:%d)' %
                                  (m.group(2), old[1], old[2], f, ln))
                    self.sets[m.group(2)] = (CLS[m.group(1)], f, ln)
                    # The order mode, an argument of the declaration;
                    # none found counts as the strictest.
                    end = text.find(';', m.end())
                    o = ORDER_RE.search(text, m.end(),
                                        end if end >= 0 else len(text))
                    if not o:
                        self.warn('set %s (%s:%d): no ZAPOS_ORDER_* mode, '
                                  'taken as SEMANTICORDER' %
                                  (m.group(2), f, ln))
                    self.order[m.group(2)] = ORDER[o.group(1)] if o else 'S'
                for m in WRITES_RE.finditer(text):
                    if not self._in_define(lines, text, m.start()):
                        self.writes[m.group(2)].add((m.group(1), f))
            if 'ZAPOS_REPLACEABLE' in text:
                for m in ACT_RE.finditer(text):
                    if not self._in_define(lines, text, m.start()):
                        self.act.add(m.group(1))
                for m in INPLACE_RE.finditer(text):
                    if self._in_define(lines, text, m.start()):
                        continue
                    if m.group(1):
                        self.body_of[m.group(2)] = m.group(1)
                    else:
                        name = m.group(3) or m.group(4)
                        self.body_of[name] = name
            if 'ZAPOS_ARG_REWRITABLE' in text:
                for m in REWRITABLE_RE.finditer(text):
                    if self._in_define(lines, text, m.start()):
                        continue
                    if m.group(3):
                        self.rewritable[m.group(3)] = m.group(3)
                    else:
                        self.rewritable[m.group(2)] = m.group(1)
            if f.endswith('.c'):
                for m in OPS_RE.finditer(text):
                    self.ops[m.group(1)].add(m.group(2))
        # Header-only writers: ZAPOS_WRITES_INLINE(set, fn), read by text
        # from every file the compiled ones include.
        self.inline_writers = set()
        for f in sorted(self.scan):
            if f in TAG_DEF_FILES:
                continue
            text = self.src.ctext(f)
            if 'ZAPOS_WRITES_INLINE' not in text:
                continue
            lines = text.split('\n')
            for m in WRITES_INLINE_RE.finditer(text):
                if self._in_define(lines, text, m.start()):
                    continue
                fn = m.group(2)
                funcs, macros = self.src.defs(f)
                if fn not in funcs and fn not in macros:
                    self.warn('%s: ZAPOS_WRITES_INLINE(%s, %s): no function '
                              'or macro %s defined there' %
                              (f, m.group(1), fn, fn))
                self.writes[fn].add((m.group(1), f))
                self.inline_writers.add(fn)
        for fn, ws in self.writes.items():
            for s, f in ws:
                if s not in self.sets:
                    self.warn('%s: ZAPOS_WRITES(%s, %s) of an undeclared set, '
                              'taken as protected' % (f, s, fn))
                    self.sets[s] = ('P', f, 0)
        for d in DEFAULT_PROTECTED_DIRS:
            self.sets[DEFAULT_SET % d] = ('P', d + '/', 0)
        self.sets[UNRESOLVED_SET] = ('P', '', 0)
        for s in self.sets:
            self.order.setdefault(s, 'F')

    @staticmethod
    def _in_define(lines, text, pos):
        ln = text.count('\n', 0, pos)
        while ln > 0 and lines[ln - 1].rstrip().endswith('\\'):
            ln -= 1
        return lines[ln].lstrip().startswith('#')

    def _indirect_rules(self, path):
        self.rules = {}				# site key -> [names]
        self.robust = collections.defaultdict(list)  # (file, fn) -> [(toks, key)]
        self.rules_used = set()
        if not os.path.exists(path):
            return
        for l in read_list(path):
            site, *targets = l.split()
            names = []
            for t in targets:
                if t == '-':
                    continue
                if t.startswith('ops:'):
                    names += sorted(self.ops.get(t[4:], ()))
                else:
                    names.append(t)
            parts = site.split(':', 2)
            toks = TOKEN_RE.findall(parts[2]) if len(parts) == 3 else None
            if toks:
                self.robust[(parts[0], parts[1])].append((toks, site))
            elif len(parts) != 2 or not (parts[1] == '*' or
                                         parts[1].isdigit()):
                self.warn('indirect.txt: bad site %s' % site)
                continue
            self.rules[site] = names
        self.robust_files = {f for f, _ in self.robust}

    def _order_allow(self, path):
        """The order rule's reviewed exceptions: {(kind, name): {set}}, from
        lines "rewrite <arg-rewritable> <set>" and "action <replaceable>
        <set>"."""
        self.order_allow = collections.defaultdict(set)
        if not os.path.exists(path):
            return
        for l in read_list(path):
            w = l.split()
            if len(w) != 3 or w[0] not in KINDS:
                self.warn('order-allow.txt: bad line %s' % l)
                continue
            self.order_allow[(w[0], w[1])].add(w[2])

    def _rule_for(self, s, f, ln):
        """The indirect.txt key that resolves the call site at @f:@ln of
        node @s, or None."""
        site = '%s:%d' % (f, ln)
        if site in self.rules:
            return site
        if f in self.robust_files:
            fn = self.src.enclosing(f, ln)
            if fn is None and self.defs.get(s, ('',))[0] == f:
                fn = base(s)
            for toks, key in self.robust.get((f, fn), ()):
                if self.src.has_tokens(f, ln, toks):
                    return key
        return f + ':*' if f + ':*' in self.rules else None

    # ---- direct writes ----

    def _default_dir(self, f):
        if not f.endswith('.c') or f in LIBRARY_FILES:
            return None
        d = f.split('/', 1)[0]
        return d if d in DEFAULT_PROTECTED_DIRS else None

    def _direct(self):
        self.direct = collections.defaultdict(set)	# node -> {set}
        self.located = set()
        byname = collections.defaultdict(list)
        for n in self.defs:
            byname[base(n)].append(n)
        ranges = collections.defaultdict(list)	# file -> [(lo, hi, fn, sets)]
        for fn, ws in self.writes.items():
            sets = {s for s, _ in ws}
            tagfiles = {f for _, f in ws}
            # Usually defined where tagged; else (a header's inline
            # function tagged in its .c file) wherever it is defined.
            nodes = byname.get(fn, [])
            nodes = [n for n in nodes if self.defs[n][0] in tagfiles] or nodes
            for n in nodes:
                self.direct[n] |= sets
                self.located.add(fn)
            for f, rng in self._def_ranges(fn, nodes, tagfiles):
                ranges[f].append((rng[0], rng[1], fn, sets))
        # The default of a replaceable made in place holds its function's
        # body: oqueue_replaceable_<c> writes what <fn> writes.
        for c, fn in self.body_of.items():
            if fn in self.writes:
                for n in byname.get(REPLACEABLE_DEFAULT + c, ()):
                    self.direct[n] |= {s for s, _ in self.writes[fn]}
        # Writers inlined into a caller: an edge located in their body.
        for s, es in self.out.items():
            for dst, f, ln in es:
                for lo, hi, fn, sets in ranges.get(f, ()):
                    if lo <= ln <= hi:
                        self.direct[s] |= sets
                        self.located.add(fn)
                d = self._default_dir(f)
                if d and base(dst) in PRIMITIVES:
                    self.direct[s].add(DEFAULT_SET % d)
        # The source call graph, by name: who calls each name, for every
        # compiled function (its body from its node's location) and every
        # function and macro of the compiled files and the headers they
        # include that has no node (inlined everywhere, or a macro).
        callers = collections.defaultdict(list)	# name -> [(node, fn, file)]
        deffiles = collections.defaultdict(set)	# name -> {defining file}
        calls_at = {}
        self.init = set()
        for n, (f, line) in self.defs.items():
            L = self.src.lines(f)
            if 0 < line <= len(L):
                head = L[line - 1]
                if line > 1 and not L[line - 2].rstrip().endswith((';', '}', '{')):
                    head = L[line - 2] + ' ' + head
                if INIT_RE.search(head) or (self.meminit and
                                            MEMINIT_RE.search(head)):
                    self.init.add(n)
            b = base(n)
            deffiles[b].add(f)
            calls = calls_at.get((f, line))
            if calls is None:
                rng = self.src.body(f, line)
                calls = self.src.calls(f, rng) if rng else set()
                calls_at[(f, line)] = calls
            d = self._default_dir(f)
            if d and not calls.isdisjoint(PRIMITIVES) and calls & PRIMITIVES - {b}:
                self.direct[n].add(DEFAULT_SET % d)
            for c in calls:
                if c != b:
                    callers[c].append((n, b, f, False))
        compiled = {(f, base(n)) for n, (f, _) in self.defs.items()}
        # Every name's calls by the source, for appliers (_appliers()).
        self.src_calls = collections.defaultdict(set)
        for f in sorted(self.scan):
            funcs, macros = self.src.defs(f)
            for name, calls in funcs.items():
                deffiles[name].add(f)
                self.src_calls[name] |= calls
                if (f, name) not in compiled:
                    for c in calls:
                        if c != name:
                            callers[c].append((None, name, f, False))
            for name, used in macros.items():
                deffiles[name].add(f)
                self.src_calls[name] |= used
                for c in used:
                    if c != name:
                        callers[c].append((None, name, f, True))
        self._inlined(callers, deffiles)
        self.invisible = sorted(set(self.writes) - self.located)
        for fn in self.invisible:
            self.warn('writer %s is not in the call graph (not built, or '
                      'inlined into no compiled function naming it)' % fn)

    def _inlined(self, callers, deffiles):
        """Writers inlined into their callers. For every call by name of a
        writer W from a function C: if no node of C has an edge to W, W was
        inlined (or has no out-of-line copy), and C writes W's sets. C (a
        node without the edge, or a function with no node) then carries
        W's writes into its own callers, which write them if they have no
        edge to C nor to W: chains of inline writers. A macro is
        transparent: a function that uses it calls what its body names.
        A name defined only in .c files is called only from those files;
        the cut set is not passed."""
        succ_names = {}

        def has_edge(n, name):
            s = succ_names.get(n)
            if s is None:
                s = succ_names[n] = {base(d) for d, _, _ in self.out.get(n, ())}
            return name in s

        def local(x):
            files = deffiles.get(x)
            return (files if files and not any(f.endswith('.h') for f in files)
                    else None)

        expanded = {}

        def effective(d):
            """The functions that call @d, through macros."""
            r = expanded.get(d)
            if r is None:
                r, seen, stack = [], {d}, [d]
                while stack:
                    x = stack.pop()
                    loc = local(x)
                    for e in callers.get(x, ()):
                        if loc is not None and e[2] not in loc:
                            continue
                        if not e[3]:
                            r.append(e)
                        elif e[1] not in seen:
                            seen.add(e[1])
                            stack.append(e[1])
                expanded[d] = r
            return r

        sets_of = {fn: {s for s, _ in ws} for fn, ws in self.writes.items()}
        before = {base(n) for n, s in self.direct.items() if s}
        origins = {fn: {fn} for fn in self.writes}
        work = collections.deque(sorted(origins))
        pairs, inlined, marked = set(), set(), set()
        while work:
            d = work.popleft()
            org = origins[d]
            for n, name, f, _ in effective(d):
                pairs.add((n or (f, name), d))
                # A writer in the cut set counts only in its own region
                # and those of other cut-set functions.
                cut = name in self.barriers
                if n is None:
                    carry = org if cut else org - self.barriers
                    inlined.add(((f, name), d))
                else:
                    # Only what the node inlined: no edge to the callee,
                    # nor to the writer at the end of the chain.
                    if n in self.init or has_edge(n, d):
                        continue
                    carry = {w for w in org if (w == d or not has_edge(n, w))
                             and (cut or w not in self.barriers)}
                    if not carry:
                        continue
                    inlined.add((n, d))
                    for w in carry:
                        self.direct[n] |= sets_of[w]
                        self.located.add(w)
                    marked.add(base(n))
                if name in self.barriers:
                    continue
                o = origins.setdefault(name, set())
                if not carry <= o:
                    o |= carry
                    work.append(name)
        self.inline_stats = dict(
            pairs=len(pairs), inlined=len(inlined),
            writer_pairs=sum(1 for _, d in pairs if d in self.writes),
            writer_inlined=sum(1 for _, d in inlined if d in self.writes),
            carriers=sum(1 for x in origins if x not in self.writes),
            new_writers=len(marked - before))
        # What each name carries: the writers it, or what it inlines, calls.
        self.origins = origins

    def _def_ranges(self, fn, nodes, tagfiles):
        out = {}
        for n in nodes:
            f, line = self.defs[n]
            rng = self.src.body(f, line)
            if rng:
                out[f] = rng
        if not out:
            for f in sorted(tagfiles) + sorted(self.files - tagfiles):
                if f.endswith(('.c', '.h')) and fn in self.src.text(f)[0]:
                    rng = self.src.find_def(f, fn)
                    if rng:
                        out[f] = rng
                        break
        return sorted(out.items())

    # ---- edges ----

    def _cut(self, dst):
        b = base(dst)
        return (b in self.barriers or dst in self.init or
                b.startswith(CUT_PREFIXES))

    def _policy_site(self, f, ln):
        if POLICY_HEADER_RE.match(f):
            return True
        L = self.src.lines(f)
        return 0 < ln <= len(L) and bool(POLICY_SITE_RE.search(L[ln - 1]))

    def _edges(self):
        """Successor lists after the cut, static-call and indirect rules;
        self.unresolved[node] = the node's own unresolved indirect and
        static call sites, each of which makes it write UNRESOLVED_SET."""
        byname = collections.defaultdict(list)
        for n in set(self.defs) | set(self.out):
            byname[base(n)].append(n)
        self.succ = {}
        self.unresolved = collections.defaultdict(list)
        for s, es in self.out.items():
            if s in self.init:
                continue
            nxt = []
            for dst, f, ln in es:
                sct = None
                if dst.startswith(SCT_REPLACE):
                    dst = REPLACEABLE_DEFAULT + dst[len(SCT_REPLACE):]
                elif dst.startswith('__SCT__') and not self._cut(dst):
                    sct = dst
                if dst == INDIRECT or sct:
                    key = self._rule_for(s, f, ln)
                    if key is not None:
                        self.rules_used.add(key)
                        for t in self.rules[key]:
                            nxt += [x for x in byname.get(t, ())
                                    if not self._cut(x)]
                    elif not self._policy_site(f, ln):
                        self.unresolved[s].append(
                            '%s:%d(%s)' % (f, ln, sct) if sct else
                            '%s:%d' % (f, ln))
                    continue
                if not self._cut(dst):
                    nxt.append(dst)
            self.succ[s] = sorted(set(nxt))
        for site in sorted(set(self.rules) - self.rules_used):
            self.warn('indirect.txt: no indirect or static call at %s' %
                      site)
        # Fail closed: a write behind an unresolved site cannot be ruled
        # out.
        for n in self.unresolved:
            self.direct[n].add(UNRESOLVED_SET)

    def _appliers(self):
        """The applier oqueue_apply_<c> of each replaceable of actions <c>,
        an always-inline function with no node, as a node of its own that
        the default oqueue_replaceable_<c> has an edge to: what applying an
        action writes is in the default's region. Its calls, by the source,
        through the inline functions and macros it calls: a writer's sets
        and those it carries, an edge to each compiled function, and a call
        of a replaceable's body (__oqueue_replaceable_body_<d>, made by
        macro) an edge to that replaceable's default, which holds it."""
        byname = collections.defaultdict(list)
        for n in set(self.defs) | set(self.succ):
            byname[base(n)].append(n)
        sets_of = {fn: {s for s, _ in ws} for fn, ws in self.writes.items()}
        self.appliers = {}			# replaceable -> its node
        for c in sorted(self.act):
            name = APPLY + c
            where = next((f for f in sorted(self.scan)
                          if name in self.src.defs(f)[0]), None)
            dflt = byname.get(REPLACEABLE_DEFAULT + c)
            if where is None or not dflt:
                if dflt:
                    self.warn('replaceable of actions %s: no %s found' %
                              (c, name))
                continue
            node = where + ':' + name
            direct, succ = set(), set()
            seen, todo = {name}, [name]
            while todo:
                for y in sorted(self.src_calls.get(todo.pop(), ())):
                    if y in seen:
                        continue
                    seen.add(y)
                    if y.startswith(BODY):
                        succ.update(byname.get(REPLACEABLE_DEFAULT +
                                               y[len(BODY):], ()))
                        continue
                    if y in self.barriers or y.startswith(CUT_PREFIXES):
                        continue
                    nodes = [x for x in byname.get(y, ())
                             if not self._cut(x)]
                    if nodes:
                        succ.update(nodes)
                        continue
                    # Inline: what it carries, and what it calls.
                    for w in self.origins.get(y, ()):
                        direct |= sets_of.get(w, set())
                    todo.append(y)
            self.direct[node] |= direct
            self.succ[node] = sorted(succ - {node})
            for d in dflt:
                self.succ[d] = sorted(set(self.succ.get(d, ())) | {node})
            self.appliers[c] = node

    # ---- regions ----

    def _regions(self):
        names = sorted(self.sets)
        self.set_names = names
        self.set_bit = {s: 1 << (i + 1) for i, s in enumerate(names)}
        # Sets no eBPF replacement may reach: protected ones, and those
        # whose order is part of their contents.
        self.prot_mask = self.sem_mask = 0
        for s, b in self.set_bit.items():
            if self.sets[s][0] == 'P':
                self.prot_mask |= b
            if self.order[s] == 'S':
                self.sem_mask |= b
        self.refuse_mask = self.prot_mask | self.sem_mask
        own = {}
        nodes = set(self.succ) | set(self.defs) | set(self.direct)
        for n in nodes:
            m = 0
            for s in self.direct.get(n, ()):
                m |= self.set_bit[s]
            if self.unresolved.get(n):
                m |= 1
            own[n] = m
        self.region = self._close(nodes, own)

    def _close(self, nodes, own):
        """region[n] = OR of own[] over every node reachable from n
        (iterative Tarjan; SCCs come out successors first)."""
        index, low, onstack, stack = {}, {}, set(), []
        comp_of, comp_mask = {}, []
        counter = 0
        for root in sorted(nodes):
            if root in index:
                continue
            work = [(root, iter(self.succ.get(root, ())))]
            index[root] = low[root] = counter
            counter += 1
            stack.append(root)
            onstack.add(root)
            while work:
                v, it = work[-1]
                pushed = False
                for w in it:
                    if w not in index:
                        index[w] = low[w] = counter
                        counter += 1
                        stack.append(w)
                        onstack.add(w)
                        work.append((w, iter(self.succ.get(w, ()))))
                        pushed = True
                        break
                    if w in onstack:
                        low[v] = min(low[v], index[w])
                if pushed:
                    continue
                work.pop()
                if work:
                    u = work[-1][0]
                    low[u] = min(low[u], low[v])
                if low[v] == index[v]:
                    c = len(comp_mask)
                    members = []
                    while True:
                        w = stack.pop()
                        onstack.discard(w)
                        comp_of[w] = c
                        members.append(w)
                        if w == v:
                            break
                    m = 0
                    for w in members:
                        m |= own.get(w, 0)
                        for x in self.succ.get(w, ()):
                            cx = comp_of.get(x)
                            if cx is not None and cx != c:
                                m |= comp_mask[cx]
                    comp_mask.append(m)
        return {n: comp_mask[comp_of[n]] for n in comp_of}

    # ---- queries ----

    def is_act(self, n):
        b = base(n)
        return (b.startswith(REPLACEABLE_DEFAULT) and
                b[len(REPLACEABLE_DEFAULT):] in self.act)

    def flags(self, n):
        m = self.region.get(n, 0)
        f = 0
        if self.is_act(n):
            f |= F_ACT
        elif m & self.refuse_mask:
            f |= F_PROTECTED
        if m & 1:
            f |= F_INDIRECT
        if any(self.refused(s) and s != UNRESOLVED_SET
               for s in self.direct.get(n, ())):
            f |= F_DIRECT
        return f

    def sets_of(self, mask):
        return [s for s in self.set_names if mask & self.set_bit[s]]

    def refused(self, s):
        """Whether no eBPF replacement may reach set @s: it is protected
        (or undeclared, or a pseudo-set) or SEMANTICORDER."""
        return self.sets[s][0] == 'P' or self.order[s] == 'S'

    def describe(self, s):
        """Set @s for a reason: "protected set X", "protected
        SEMANTICORDER set X" or "SEMANTICORDER set X (reconstructible)"
        (kernel/zapos/reach.c's set_desc()); for INIT_SET, "init code"."""
        if s == INIT_SET:
            return 'init code, not called after boot'
        cls, o = self.sets[s][0], self.order[s]
        if cls == 'P':
            return 'protected %sset %s' % (
                'SEMANTICORDER ' if o == 'S' else '', s)
        return '%sset %s (%s)' % ('SEMANTICORDER ' if o == 'S' else '', s,
                                  CLS_NAME[cls])

    def label(self, s):
        """Set @s in a set list: "name(P)", with the order if it is not
        FREE: "name(R,D)", "name(P,S)"."""
        o = self.order[s]
        return '%s(%s%s)' % (s, self.sets[s][0], '' if o == 'F' else ',' + o)

    def unresolved_only(self, mask):
        """Whether region @mask reaches a refused set only through
        unresolved indirect or static calls."""
        u = self.set_bit[UNRESOLVED_SET]
        return bool(mask & u) and not mask & self.refuse_mask & ~u

    def witnesses(self):
        """For every node reaching a refused set's writer: (dist, next
        node, refused set of the writer at the end of the path). Paths to
        a real set first; unresolved_indirect only for the nodes that reach
        no real one."""
        pred = collections.defaultdict(list)
        for s, ds in self.succ.items():
            for d in ds:
                pred[d].append(s)
        best = {}
        real, unres = [], []
        for n in sorted(self.direct):
            ps = [s for s in sorted(self.direct[n])
                  if self.refused(s) and s != UNRESOLVED_SET]
            if ps:
                real.append((n, ps[0]))
            elif UNRESOLVED_SET in self.direct[n]:
                unres.append((n, UNRESOLVED_SET))
        for seeds in (real, unres):
            q = collections.deque()
            for n, s in seeds:
                if n not in best:
                    best[n] = (0, None, s)
                    q.append(n)
            while q:
                n = q.popleft()
                d, _, s = best[n]
                for p in pred.get(n, ()):
                    if p not in best:
                        best[p] = (d + 1, n, s)
                        q.append(p)
        return best

    @staticmethod
    def witness_key(best):
        """Sort key choosing a node's witness: a real set, then the
        shortest path."""
        return lambda x: (best[x][2] == UNRESOLVED_SET, best[x][0], x)

    def witness_site(self, n, best):
        """The unresolved call site at the end of @n's witness path."""
        while best[n][1] is not None:
            n = best[n][1]
        sites = self.unresolved.get(n)
        return sorted(sites)[0] if sites else None

    def path(self, n, best):
        p = []
        while n is not None and n in best:
            p.append(base(n))
            n = best[n][1]
        return p

    def nodes_named(self, name):
        return sorted(n for n in self.defs if base(n) == name)

    def unresolved_in(self, root):
        seen, q, out = {root}, collections.deque([root]), []
        while q:
            n = q.popleft()
            out += ['%s in %s' % (s, base(n)) for s in self.unresolved.get(n, ())]
            for x in self.succ.get(n, ()):
                if x not in seen:
                    seen.add(x)
                    q.append(x)
        return out

    def query(self, name, best=None):
        """Merged answer for a plain function name, over its run-time
        definitions; for init code only, refused for the pseudo-set
        INIT_SET (flags F_INIT, as the kernel refuses what its table
        lacks); None if not compiled."""
        nodes = self.nodes_named(name)
        if not nodes:
            return None
        run = [n for n in nodes if n not in self.init]
        if not run:
            return dict(name=name, flags=F_PROTECTED | F_INIT, sets=[],
                        witness=(INIT_SET, [name]), site=None,
                        unresolved_only=False, nodes=nodes)
        nodes = run
        best = best if best is not None else self.witnesses()
        mask, fl = 0, 0
        for n in nodes:
            mask |= self.region.get(n, 0)
            fl |= self.flags(n)
        if fl & F_ACT:
            fl &= ~F_PROTECTED
        wit, site = None, None
        if fl & F_PROTECTED:
            cand = [n for n in nodes if n in best]
            n = min(cand, key=self.witness_key(best))
            wit = (best[n][2], self.path(n, best))
            if best[n][2] == UNRESOLVED_SET:
                site = self.witness_site(n, best)
        return dict(name=name, flags=fl, sets=self.sets_of(mask), witness=wit,
                    site=site, unresolved_only=self.unresolved_only(mask),
                    nodes=nodes)

    # ---- the order rule ----

    def _named(self, name):
        """The nodes of the functions named @name (not __init/__exit)."""
        if getattr(self, '_byname', None) is None:
            self._byname = collections.defaultdict(list)
            for n in sorted(self.defs):
                if n not in self.init:
                    self._byname[base(n)].append(n)
        return self._byname.get(name, [])

    def order_names(self):
        """[(kind, name)] the order rule judges, sorted by name: every
        arg-rewritable in the graph (each replaceable is one) and every
        replaceable of actions."""
        k = len(REPLACEABLE_DEFAULT)
        reps = {base(x)[k:] for x in self.defs if x not in self.init and
                base(x).startswith(REPLACEABLE_DEFAULT)}
        rw = reps | {m for m, fn in self.rewritable.items()
                     if self._named(fn)}
        out = [('rewrite', m) for m in rw]
        out += [('action', c) for c in reps & self.act]
        return sorted(out, key=lambda x: (x[1], KINDS.index(x[0])))

    def _order_fns(self, kind, name):
        """The names of the functions order_starts() judges."""
        if kind == 'action':
            return {REPLACEABLE_DEFAULT + name}
        return {name, self.rewritable.get(name, name),
                self.body_of.get(name, name), REPLACEABLE_DEFAULT + name}

    def order_starts(self, kind, name):
        """The nodes whose regions the order rule judges for @kind of
        @name: for an action, the replaceable's default (and, through it,
        its applier); for an arg-rewriter, every function the rewritten
        arguments flow into: the function made arg-rewritable (named
        @name, or the one ZAPOS_ARG_REWRITABLE_FN_AS() or a replaceable
        made in place names) and a replaceable's default."""
        return sorted(n for x in self._order_fns(kind, name)
                      for n in self._named(x))

    def order_verdict(self, kind, name):
        """The order rule on an eBPF arg-rewriter (@kind 'rewrite') of
        @name or on the action (@kind 'action') of replaceable @name: None
        if the graph has none of its functions, else a dict: name, kind,
        set (a SEMANTICORDER set, or unresolved_indirect, its region
        reaches that order-allow.txt does not excuse; INIT_SET if its
        functions are init code only: no order record, refused; None:
        allowed), path (a shortest call path to that set's writer), site
        (the unresolved call that path ends at, for unresolved_indirect),
        allowed (the sets its region reaches that order-allow.txt
        excuses)."""
        starts = self.order_starts(kind, name)
        if not starts:
            init = sorted(x for x in self._order_fns(kind, name)
                          if self.nodes_named(x))
            if not init:
                return None
            return dict(name=name, kind=kind, set=INIT_SET, path=init[:1],
                        site=None, allowed=[])
        excused = self.order_allow.get((kind, name), set())
        u = self.set_bit[UNRESOLVED_SET]
        bad = self.sem_mask | u
        for s in excused:
            bad &= ~self.set_bit.get(s, 0)
        mask = 0
        for n in starts:
            mask |= self.region.get(n, 0)
        out = dict(name=name, kind=kind, set=None, path=None, site=None,
                   allowed=sorted(excused & set(self.sets_of(mask))))
        if not mask & bad:
            return out
        # A real set first, as for the witnesses.
        target = bad & ~u if mask & bad & ~u else u
        prev = {n: None for n in starts}
        q = collections.deque(starts)
        while q:
            n = q.popleft()
            hit = [s for s in sorted(self.direct.get(n, ()))
                   if self.set_bit[s] & target]
            if hit:
                path, x = [], n
                while x is not None:
                    path.append(base(x))
                    x = prev[x]
                out.update(set=hit[0], path=path[::-1])
                if hit[0] == UNRESOLVED_SET:
                    out['site'] = sorted(self.unresolved[n])[0]
                return out
            for x in self.succ.get(n, ()):
                if x not in prev and self.region.get(x, 0) & target:
                    prev[x] = n
                    q.append(x)
        return out

    def order_text(self, v):
        """The reason an order verdict @v refuses, as one line."""
        if v['set'] == UNRESOLVED_SET:
            return 'reaches an unresolved indirect call at %s: %s' % (
                v['site'], ' -> '.join(v['path']))
        if v['set'] == INIT_SET:
            return 'is init code, not called after boot: %s' % v['path'][0]
        return 'reaches %s: %s' % (self.describe(v['set']),
                                   ' -> '.join(v['path']))


# ---- the kernel table ----

def table(g):
    """Rows (name, flags, [set ids], next key index or -1, witness set id
    or -1), sorted by name, the set list [(name, cls, order)], [(row,
    site)]: for each row whose witness is unresolved_indirect and that makes
    such a call itself (the end of a witness path), its first unresolved
    site; and the order rule's records [(name, kind id, set id or -1, path
    or None, site or None)], sorted by name and kind."""
    best = g.witnesses()
    keys = collections.defaultdict(list)
    for n in g.defs:
        if n not in g.init:
            keys[base(n)].append(n)
    names = sorted(keys)
    idx = {k: i for i, k in enumerate(names)}
    sid = {s: i for i, s in enumerate(g.set_names)}
    rows, sites = [], []
    for k in names:
        mask, fl = 0, 0
        for n in keys[k]:
            mask |= g.region.get(n, 0)
            fl |= g.flags(n)
        if fl & F_ACT:
            fl &= ~F_PROTECTED
        nxt, wset = -1, -1
        if fl & F_PROTECTED:
            n = min((x for x in keys[k] if x in best),
                    key=g.witness_key(best))
            d, nn, s = best[n]
            wset = sid[s]
            if nn is not None and base(nn) in idx and base(nn) != k:
                nxt = idx[base(nn)]
            own = sorted(x for n in keys[k] for x in g.unresolved.get(n, ()))
            if s == UNRESOLVED_SET and own:
                sites.append((len(rows), own[0]))
        rows.append((k, fl, [sid[s] for s in g.sets_of(mask)], nxt, wset))
    sets = [(s, g.sets[s][0], g.order[s]) for s in g.set_names]
    orders = []
    for kind, name in g.order_names():
        v = g.order_verdict(kind, name)
        orders.append((name, KINDS.index(kind),
                       sid[v['set']] if v['set'] else -1,
                       ' -> '.join(v['path']) if v['path'] else None,
                       v['site']))
    return rows, sets, sites, orders


def write_asm(g, out):
    rows, sets, sites, orders = table(g)
    strs, stroff, end = [], {}, [0]

    def string(s):
        if s not in stroff:
            stroff[s] = end[0]
            end[0] += len(s) + 1
            strs.append(s)
        return stroff[s]

    lists, listoff, flat = [], {}, []
    for r in rows:
        t = tuple(r[2])
        if t not in listoff:
            listoff[t] = len(flat)
            flat += t
    with open(out, 'w') as fh:
        w = fh.write
        w('/* SPDX-License-Identifier: GPL-2.0 */\n'
          '/* Generated by scripts/zapos/reach.py: do not edit. */\n'
          '\t.section .rodata, "a"\n\t.balign 4\n')
        w('\t.globl zapos_reach_nr_fns\nzapos_reach_nr_fns:\n\t.long %d\n' %
          len(rows))
        w('\t.globl zapos_reach_nr_sets\nzapos_reach_nr_sets:\n\t.long %d\n' %
          len(sets))
        # struct zapos_reach_set { u32 name; u16 cls, order; }
        w('\t.globl zapos_reach_sets\nzapos_reach_sets:\n')
        for s, c, o in sets:
            w('\t.long %d\n\t.short %d, %d\n' % (string(s), CLS_ID[c],
                                                 ORDER_ID[o]))
        # struct zapos_reach_fn { u32 name, sets, next; u16 nr_sets, flags;
        #			 u32 wset; }
        w('\t.globl zapos_reach_fns\nzapos_reach_fns:\n')
        for k, fl, ids, nxt, wset in rows:
            w('\t.long %d, %d, %d\n\t.short %d, %d\n\t.long %d\n' %
              (string(k), listoff[tuple(ids)], nxt & 0xffffffff, len(ids),
               fl, wset & 0xffffffff))
        w('\t.globl zapos_reach_setlist\nzapos_reach_setlist:\n')
        for i in range(0, len(flat), 16):
            w('\t.short %s\n' % ', '.join(str(x) for x in flat[i:i + 16]))
        # struct zapos_reach_site { u32 fn; u32 site; }, sorted by fn
        w('\t.balign 4\n\t.globl zapos_reach_nr_sites\nzapos_reach_nr_sites:\n'
          '\t.long %d\n' % len(sites))
        w('\t.globl zapos_reach_sites\nzapos_reach_sites:\n')
        for r, site in sites:
            w('\t.long %d, %d\n' % (r, string(site)))
        # struct zapos_reach_order { u32 name; u16 kind, set; u32 path,
        #			    site; }, sorted by name and kind
        w('\t.globl zapos_reach_nr_orders\nzapos_reach_nr_orders:\n'
          '\t.long %d\n' % len(orders))
        w('\t.globl zapos_reach_orders\nzapos_reach_orders:\n')
        for name, kind, s, path, site in orders:
            w('\t.long %d\n\t.short %d, %d\n\t.long %d, %d\n' %
              (string(name), kind, s & 0xffff,
               string(path) if path else 0xffffffff,
               string(site) if site else 0xffffffff))
        w('\t.balign 4\n\t.globl zapos_reach_strs\nzapos_reach_strs:\n')
        for s in strs:
            w('\t.asciz "%s"\n' % s)
    return rows, sets, sites, orders


def main(argv):
    srctree, asm, stats, verbose, args = '.', None, False, False, []
    config = None
    it = iter(argv)
    for a in it:
        if a == '--srctree':
            srctree = next(it)
        elif a == '--asm':
            asm = next(it)
        elif a == '--config':
            config = next(it)
        elif a == '--stats':
            stats = True
        elif a in ('-v', '--verbose'):
            verbose = True
        elif a in ('-h', '--help'):
            print(__doc__)
            return 0
        else:
            args.append(a)
    ci = ci_files(args)
    if not ci:
        print('reach: no .ci files (build with CONFIG_ZAPOS_REACH)',
              file=sys.stderr)
        return 1
    config = config or find_config(args)
    g = Graph(ci, srctree, config=read_config(config) if config else None)
    # Stale indirect.txt entries are always shown: their sites fail closed;
    # so are bad order-allow.txt lines.
    for w in g.warnings:
        if verbose or w.startswith(('indirect.txt', 'order-allow.txt')):
            print('reach: ' + w, file=sys.stderr)
    rows, sets, sites, orders = write_asm(g, asm) if asm else table(g)
    if stats:
        n = collections.Counter()
        for r in rows:
            for b, name in ((F_PROTECTED, 'protected'), (F_ACT, 'act'),
                            (F_INDIRECT, 'indirect'), (F_DIRECT, 'direct')):
                if r[1] & b:
                    n[name] += 1
        print('reach: %d .ci, %d functions, %d sets (%d protected, %d '
              'SEMANTICORDER, %d DERIVED), %d tagged writers (%d '
              'header-only, %d not located), %d warnings%s; functions: %s' %
              (len(ci), len(rows), len(sets),
               sum(1 for _, c, _ in sets if c == 'P'),
               sum(1 for _, _, o in sets if o == 'S'),
               sum(1 for _, _, o in sets if o == 'D'), len(g.writes),
               len(g.inline_writers), len(g.invisible), len(g.warnings),
               '' if verbose or not g.warnings else ' (-v lists them)',
               dict(sorted(n.items()))), file=sys.stderr)
        for k, what in enumerate(('arg-rewritables',
                                  'replaceables of actions')):
            refused = [o[0] for o in orders if o[1] == k and o[2] >= 0]
            print('reach: order rule: %d %s, %d refused%s' %
                  (sum(1 for o in orders if o[1] == k), what, len(refused),
                   ': ' + ' '.join(refused) if verbose and refused else ''),
                  file=sys.stderr)
        print('reach: %d unresolved indirect or static call sites in %d '
              'functions, %d functions refused only for them' %
              (sum(len(x) for x in g.unresolved.values()), len(g.unresolved),
               sum(1 for r in rows if r[1] & F_PROTECTED and
                   r[4] == g.set_names.index(UNRESOLVED_SET))),
              file=sys.stderr)
        print('reach: inline writers: %(writer_pairs)d calls of a writer by '
              'name, %(writer_inlined)d with no edge (inlined); with '
              '%(carriers)d inline carriers, %(pairs)d calls, %(inlined)d '
              'inlined; %(new_writers)d functions newly writers' %
              g.inline_stats, file=sys.stderr)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
