#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""
Vet OQueue policies, out of the kernel, by the ZAPOS rules
(Documentation/trace/oqueue.rst "Checking policies"): whether a
policy must be rejected because it could write state the kernel cannot
recover after revoking it.

    scripts/zapos/check.py [--reach BUILD]... [--srctree DIR] [--strict]
                          [--json] [--allow KFUNC]... [-j N]
                          [--why-refused] [--require-guards]
                          [--oqueuefs DIR] INPUT...

INPUT is any mix of:

 * eBPF objects (*.bpf.o): each struct_ops map (oqueue_replacement_<name>,
   oqueue_guard_<name>, oqueue_arg_rewriter_<name>,
   oqueue_arg_rewriter_guard_<name>, oqueue_bpf_policy,
   oqueue_bpf_observer, oqueue_bpf_guard, oqueue_bpf_weak_observer,
   oqueue_bpf_thread), its programs and the policy it names. A replacement
   gets the reachability verdict of the replaceable it replaces (REFUSED: it
   reaches a protected or SEMANTICORDER set, with the set, its class and
   order, and a call path to its writer; ALLOWED; ACTION: a replaceable of
   actions, whose action the kernel applies, unless the action reaches a
   SEMANTICORDER set: REFUSED); an arg-rewriter gets the order rule's
   verdict (REFUSED if the functions its arguments flow into reach a
   SEMANTICORDER set, else ALLOWED); guards, observers, weak observers and
   threads replace nothing. Every kfunc a program calls (directly or through
   its subprograms) is looked up too: a kfunc whose region writes a
   protected or SEMANTICORDER set lets the program write such state through
   the trusted boundary, unless the kfunc is a trusted side action (flagged
   KF_ZAPOS_TRUSTED in the kernel, or --allow); the kernel refuses such
   programs when their map is attached. A thread's kfuncs called outside a
   thread (oqueue_bpf_thread, a guard's run()) are an error: the verifier
   refuses them.
 * Livepatch source patches (*.patch): the replaceables and
   arg-rewritables each adds, with their verdicts over the call graph of
   the patched code (the translation units the patch changes are compiled
   again from the build's own commands, with -fcallgraph-info, into a
   temporary directory; nothing in BUILD or the source tree is written),
   the functions whose bodies it changes (which a livepatch replaces),
   marked when they write a protected set themselves, and
   tools/oqueue/livepatch/check-patch.py's mechanical classification.
 * Kernel modules (*.ko), livepatches among them: the replaceables and
   arg-rewritables each defines, those of the kernel it uses, and, for a
   livepatch, the kernel functions it carries new versions of.
 * Module sources (*.c): the replaceables it attaches replacements, guards
   or arg-rewriters to (oqueue_attach_*(), oqueue_policy_add*(), or by name
   from a string), the observers and policy guards it adds, and the
   replaceables and arg-rewritables it defines.

A replaceable or arg-rewritable that a livepatch or a module adds is
trusted by the running kernel, which does not check eBPF replacements or
arg-rewriters of it; this script does, by the kernel's rules: one that
reaches a protected or SEMANTICORDER set, or an unresolved indirect or
static call (which fails closed), is an error, as is an arg-rewritable (a
replaceable is one too) whose functions reach a SEMANTICORDER set or an
unresolved call. Replacements a module attaches are trusted code and are
reported, not refused. An eBPF replacement or arg-rewriter of a
replaceable that another input adds gets that input's verdict.

--reach BUILD: the build directory of a CONFIG_ZAPOS_REACH kernel (its .ci
files; modules built in it are included); more directories add the .ci
files of out-of-tree code. Without it, inputs are only parsed. --srctree:
the source tree BUILD was built from (default: BUILD/source, else BUILD's
Makefile, else .). --strict makes warnings errors: kfuncs that write
protected sets without being trusted side actions, replaceables not in
the call graph, livepatches that replace a protected set's writer.
--json prints the report as JSON. -j N builds up to N patched call graphs
at once (each takes a few GB). --why-refused (with --reach; INPUT is then
optional) adds the replaceables of BUILD refused only because of
unreviewed indirect or static calls, with their sites, and the verdict
counts without and with that rule (scripts/zapos/check-reach.py).

--require-guards reports what oqueue.guards_required=1 would refuse, as
warnings (errors with --strict): an eBPF replacement of a replaceable that
no decision or exit guard guards, and a policy that no guard of its name
or of "*" guards. Guards are those of the inputs (eBPF guard maps, and the
guards a module source attaches) and, with --oqueuefs DIR (an oqueuefs
mount, e.g. /sys/kernel/oqueue), those its "guards" lists.

Exit status: 0, 1 if anything is an error, 2 on bad usage.
"""
import argparse
import collections
import glob
import importlib.util
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import reach  # noqa: E402


def _module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


check_reach = _module('check_reach', os.path.join(HERE, 'check-reach.py'))
check_patch = _module('check_patch', os.path.join(
    HERE, '..', '..', 'tools', 'oqueue', 'livepatch', 'check-patch.py'))

ERROR, WARNING, NOTE = 'error', 'warning', 'note'
DEFAULT = reach.REPLACEABLE_DEFAULT

# struct_ops types, by name prefix (longest first) or whole name. libbpf
# drops a "___flavor" suffix when it matches them.
TYPE_PREFIXES = (
    ('oqueue_replacement_', 'replacement'),
    ('oqueue_arg_rewriter_guard_', 'arg-rewriter-guard'),
    ('oqueue_arg_rewriter_', 'arg-rewriter'),
    ('oqueue_guard_', 'guard'),
)
# Objects built for kernels before the consumer -> replacement rename: no
# such type exists any more.
LEGACY_PREFIXES = (('oqueue_consumer_', 'replacement'),)
TYPE_NAMES = {
    'oqueue_bpf_policy': 'policy',
    'oqueue_bpf_observer': 'observer',
    'oqueue_bpf_guard': 'policy-guard',
    'oqueue_bpf_weak_observer': 'weak-observer',
    'oqueue_bpf_thread': 'thread',
}
# char[] members: a map's policy and OQueue path, and its name: an
# oqueue_bpf_policy's is its policy, a weak observer's its handle's, a
# thread's its thread's.
STRING_MEMBERS = {'policy': 'policy', 'path': 'path'}
NAME_MEMBER = {'oqueue_bpf_policy': 'policy',
               'oqueue_bpf_weak_observer': 'handle',
               'oqueue_bpf_thread': 'thread'}
# kfuncs that wait, for the programs that run on a thread only: a
# thread's, and a guard's (its run()).
THREAD_KFUNCS = ('bpf_oqueue_weak_wait', 'bpf_oqueue_thread_sleep_ms',
                 'bpf_oqueue_thread_should_stop')
THREAD_KINDS = ('thread', 'policy-guard')

EM_BPF = 247
SHF_EXECINSTR = 4
BPF_CALL = 0x85
BPF_PSEUDO_CALL = 1

KF_TRUSTED_RE = re.compile(r'\bBTF_ID_FLAGS\s*\(\s*func\s*,\s*(\w+)\s*,'
                        r'[^)]*\bKF_ZAPOS_TRUSTED\b')
REWRITABLE_RE = reach.REWRITABLE_RE
# Module code: what it attaches to, by name.
MOD_RE = [
    (re.compile(r'\boqueue_attach_replacement\s*\(\s*(\w+)'), 'replacement'),
    (re.compile(r'\boqueue_policy_add\s*\(\s*[^,()]+,\s*(\w+)'),
     'replacement'),
    (re.compile(r'\boqueue_attach_guard\s*\(\s*(\w+)'), 'guard'),
    (re.compile(r'\boqueue_attach_arg_rewriter\s*\(\s*(\w+)'),
     'arg-rewriter'),
    (re.compile(r'\boqueue_policy_add_arg_rewriter\s*\(\s*[^,()]+,\s*(\w+)'),
     'arg-rewriter'),
    (re.compile(r'\boqueue_attach_arg_rewriter_guard\s*\(\s*(\w+)'),
     'arg-rewriter-guard'),
    (re.compile(r'\boqueue_replaceable_desc_(\w+)'), 'uses'),
]
MOD_DYNAMIC_RE = re.compile(r'\b__oqueue_(?:attach_replacement|policy_add)'
                            r'\s*\(')
MOD_OBSERVER_RE = re.compile(r'\b(oqueue_attach_observer|'
                             r'oqueue_policy_add_(?:weak_)?observer|'
                             r'oqueue_policy_add_guard\w*|'
                             r'oqueue_attach_guard_observer)\s*\(')
STRING_RE = re.compile(r'"(\w+)"')


# ---- reachability ----

class Reach:
    """A call graph and its answers, or none (inputs are only parsed)."""

    def __init__(self, g, build=None, allow=()):
        self.g = g
        self.best = g.witnesses() if g else None
        self.allow = set(allow)
        self.vmlinux = set()		# symbols of vmlinux, from System.map
        if build and os.path.exists(os.path.join(build, 'System.map')):
            with open(os.path.join(build, 'System.map')) as fh:
                self.vmlinux = {l.split()[2] for l in fh if l.count(' ') >= 2}
        self.added = {}			# replaceable -> (input, verdict)
        self.known = set(check_reach.replaceable_names(g)) if g else set()

    def verdict(self, fn):
        if not self.g:
            return dict(name=fn, verdict='UNCHECKED', flags=0, sets=[],
                        witness=None, indirect=[])
        return check_reach.verdict(self.g, fn, self.best)

    def replaceable(self, c):
        v = self.verdict(DEFAULT + c)
        if v['verdict'] == 'UNKNOWN' and c in self.added:
            src, av = self.added[c]
            v = dict(av, via=src)
        v['builtin'] = ('oqueue_replaceable_desc_' + c) in self.vmlinux
        return v

    def rewriter(self, m):
        """The order rule's verdict on an eBPF arg-rewriter of @m, in the
        shape of verdict(): verdict REFUSED, ALLOWED or UNKNOWN, the sets
        of the functions it rewrites the arguments of, reason (why it is
        refused), rewrite (reach.Graph.order_verdict())."""
        v = self.replaceable(m) if m in self.known else self.verdict(m)
        r = v.get('rewrite')
        if r is None and self.g and m in self.added:
            src, av = self.added[m]
            v, r = dict(av, via=src), av.get('rewrite')
        return dict(v, verdict=('UNCHECKED' if not self.g else 'UNKNOWN'
                                if r is None else 'REFUSED' if r['set']
                                else 'ALLOWED'),
                    reason=self.g.order_text(r) if r and r['set'] else None,
                    builtin=('oqueue_arg_rewritable_desc_' + m) in
                    self.vmlinux)


def graph(ci_dirs, srctree, overrides=None, ci_replace=None):
    """The call graph of @ci_dirs, read with their build's configuration
    (as the link reads it), so that #if branches it excludes, such as
    CONFIG_DEBUG_VM's, are not calls."""
    ci = reach.ci_files(ci_dirs)
    if ci_replace:
        ci = [c for c in ci if os.path.realpath(c) not in ci_replace]
        ci += sorted(set(ci_replace.values()))
    config = reach.find_config(ci_dirs)
    return reach.Graph(ci, srctree, overrides,
                       config=reach.read_config(config) if config else None)


def kfunc_allow_list(srctree):
    """Kfuncs flagged KF_ZAPOS_TRUSTED in @srctree: the trusted side actions."""
    try:
        files = subprocess.run(
            ['grep', '-rl', '--include=*.c', 'KF_ZAPOS_TRUSTED', srctree],
            capture_output=True, text=True).stdout.split()
    except OSError:
        return set()
    out = set()
    for f in files:
        with open(f, errors='replace') as fh:
            out |= set(KF_TRUSTED_RE.findall(reach.strip_c(fh.read())))
    return out


def srctree_of(build):
    src = os.path.join(build, 'source')
    if os.path.isdir(src):
        return os.path.realpath(src)
    mk = os.path.join(build, 'Makefile')
    if os.path.exists(mk):
        with open(mk) as fh:
            m = re.search(r'^include\s+(\S+)/Makefile', fh.read(), re.M)
            if m:
                return os.path.realpath(m.group(1))
    return os.path.realpath('.')


# ---- report ----

class Entry(dict):
    def __init__(self, path, kind):
        super().__init__(input=path, kind=kind, findings=[])

    def add(self, sev, msg):
        self['findings'].append(dict(severity=sev, message=msg))


def fmt_sets(sets):
    return ' '.join(check_reach.set_label(s) for s in sets) or '-'


def witness(v):
    w = check_reach.witness_text(v)
    if v.get('unresolved_only'):
        w += (' (refused only because of %d unreviewed indirect or static '
              'calls in its region: review them in '
              'scripts/zapos/indirect.txt)' % len(v['indirect']))
    return w


def refused_sets(v):
    """The sets of verdict @v that no eBPF policy may write: protected or
    SEMANTICORDER."""
    return [s for s, c, o in v['sets'] if c == 'P' or o == 'S']


# ---- eBPF objects ----

def elf(path):
    import io
    from elftools.elf.elffile import ELFFile
    with open(path, 'rb') as fh:
        return ELFFile(io.BytesIO(fh.read()))


def is_bpf_object(path):
    try:
        with open(path, 'rb') as fh:
            h = fh.read(20)
    except OSError:
        return False
    if h[:4] != b'\x7fELF':
        return False
    return struct.unpack('<H' if h[5] == 1 else '>H', h[18:20])[0] == EM_BPF


def btf_types(path):
    out = subprocess.run(['bpftool', '-j', 'btf', 'dump', 'file', path],
                         capture_output=True, text=True, check=True).stdout
    return {t['id']: t for t in json.loads(out)['types']}


def resolve(types, tid):
    t = types.get(tid)
    while t and t['kind'] in ('TYPEDEF', 'CONST', 'VOLATILE', 'RESTRICT',
                              'TYPE_TAG'):
        t = types.get(t['type_id'])
    return t


def bpf_object(path):
    """The OQueue struct_ops maps of the eBPF object at @path: [{name,
    type, kind, target, policy, path, programs: [{member, name, kfuncs}]}],
    a program's kfuncs including its subprograms'."""
    from elftools.elf.relocation import RelocationSection
    e = elf(path)
    symtab = e.get_section_by_name('.symtab')
    syms = list(symtab.iter_symbols())
    funcs = collections.defaultdict(list)	# section index -> [(lo, hi, name)]
    for s in syms:
        if s['st_info']['type'] == 'STT_FUNC' and isinstance(s['st_shndx'], int):
            funcs[s['st_shndx']].append((s['st_value'],
                                         s['st_value'] + s['st_size'], s.name))

    def func_at(sec, off):
        for lo, hi, n in funcs.get(sec, ()):
            if lo <= off < hi or (lo == off == hi):
                return n
        return None

    calls = collections.defaultdict(set)	# function -> {callee}
    kfuncs = collections.defaultdict(set)	# function -> {kfunc}
    relocated = collections.defaultdict(set)
    struct_ops_rel = collections.defaultdict(dict)	# section -> {off: sym}
    for rs in e.iter_sections():
        if not isinstance(rs, RelocationSection):
            continue
        ti = rs['sh_info']
        tgt = e.get_section(ti)
        if tgt.name.startswith('.struct_ops'):
            for r in rs.iter_relocations():
                struct_ops_rel[tgt.name][r['r_offset']] = \
                    symtab.get_symbol(r['r_info_sym']).name
            continue
        if not tgt['sh_flags'] & SHF_EXECINSTR:
            continue
        data = tgt.data()
        for r in rs.iter_relocations():
            off = r['r_offset']
            relocated[ti].add(off)
            if data[off] != BPF_CALL:
                continue
            caller = func_at(ti, off)
            sym = symtab.get_symbol(r['r_info_sym'])
            if sym['st_shndx'] == 'SHN_UNDEF':
                kfuncs[caller].add(sym.name)
            elif sym['st_info']['type'] == 'STT_FUNC':
                calls[caller].add(sym.name)
            elif sym['st_info']['type'] == 'STT_SECTION':
                imm = struct.unpack_from('<i', data, off + 4)[0]
                callee = func_at(sym['st_shndx'],
                                 sym['st_value'] + (imm + 1) * 8)
                if callee:
                    calls[caller].add(callee)
    # Calls within a section that need no relocation.
    for i, sec in enumerate(e.iter_sections()):
        if not sec['sh_flags'] & SHF_EXECINSTR or sec['sh_type'] != 'SHT_PROGBITS':
            continue
        data = sec.data()
        for off in range(0, len(data) - 7, 8):
            if (data[off] == BPF_CALL and data[off + 1] >> 4 == BPF_PSEUDO_CALL
                    and off not in relocated[i]):
                imm = struct.unpack_from('<i', data, off + 4)[0]
                callee = func_at(i, off + (imm + 1) * 8)
                if callee:
                    calls[func_at(i, off)].add(callee)

    def closure(fn):
        seen, todo, out = {fn}, [fn], set()
        while todo:
            f = todo.pop()
            out |= kfuncs.get(f, set())
            for c in calls.get(f, ()):
                if c not in seen:
                    seen.add(c)
                    todo.append(c)
        return out

    types = btf_types(path)
    var_type = {t['name']: t['type_id'] for t in types.values()
                if t['kind'] == 'VAR'}
    maps = []
    for s in syms:
        if not isinstance(s['st_shndx'], int):
            continue
        sec = e.get_section(s['st_shndx'])
        if not sec.name.startswith('.struct_ops') or \
                s['st_info']['type'] != 'STT_OBJECT':
            continue
        t = resolve(types, var_type.get(s.name))
        if not t or t['kind'] != 'STRUCT':
            continue
        tname = t['name'].split('___')[0]
        kind, target = TYPE_NAMES.get(tname), None
        for p, k in TYPE_PREFIXES + LEGACY_PREFIXES:
            if not kind and tname.startswith(p):
                kind, target = k, tname[len(p):]
        if not kind:
            continue
        data, base = sec.data(), s['st_value']
        m = dict(name=s.name, type=tname, kind=kind, target=target,
                 programs=[])
        for mem in t['members']:
            moff = mem['bits_offset'] // 8
            prog = struct_ops_rel[sec.name].get(base + moff)
            if prog:
                m['programs'].append(dict(member=mem['name'], name=prog,
                                          kfuncs=sorted(closure(prog))))
            elif mem['name'] in STRING_MEMBERS or (
                    mem['name'] == 'name' and tname in NAME_MEMBER):
                mt = resolve(types, mem['type_id'])
                if mt and mt['kind'] == 'ARRAY':
                    raw = data[base + moff:base + moff + mt['nr_elems']]
                    v = raw.split(b'\0')[0].decode(errors='replace')
                    key = STRING_MEMBERS.get(mem['name']) or \
                        NAME_MEMBER[tname]
                    if v:
                        m[key] = v
        maps.append(m)
    return maps


def check_bpf(path, R):
    ent = Entry(path, 'bpf')
    try:
        maps = bpf_object(path)
    except (subprocess.CalledProcessError, OSError, ValueError) as ex:
        ent.add(ERROR, 'cannot parse: %s' % ex)
        return ent
    ent['maps'] = maps
    if not maps:
        ent.add(NOTE, 'no OQueue struct_ops map')
    kf_users = collections.defaultdict(set)
    for m in maps:
        for p in m['programs']:
            for k in p['kfuncs']:
                kf_users[k].add(p['name'])
            # Only the replacements and guards of <name> may call its
            # default.
            for k in p['kfuncs']:
                if k.startswith(DEFAULT) and not (
                        m['kind'] in ('replacement', 'guard') and
                        k == DEFAULT + m['target']):
                    ent.add(ERROR, '%s calls %s, which only the replacements '
                            'and guards of %s may call: the verifier refuses '
                            'it' % (p['name'], k, k[len(DEFAULT):]))
                if k in THREAD_KFUNCS and m['kind'] not in THREAD_KINDS:
                    ent.add(ERROR, '%s calls %s, which only the programs of '
                            'threads and guards may call: the verifier '
                            'refuses it' % (p['name'], k))
        if m['type'].startswith(tuple(p for p, _ in LEGACY_PREFIXES)):
            ent.add(WARNING, 'map %s has type %s, from before the '
                    'consumer -> replacement rename: it does not load on '
                    'this kernel; rebuild it' % (m['name'], m['type']))
        if m['kind'] == 'replacement':
            v = R.replaceable(m['target'])
            m['reach'] = v
            where = 'map %s replaces %s' % (m['name'], m['target'])
            if v['verdict'] == 'REFUSED':
                why = ('the kernel refuses it at attach time'
                       if v['builtin'] else
                       'its replaceable comes from a module or livepatch, '
                       'so the kernel does NOT refuse it')
                ent.add(ERROR, '%s: REFUSED, %s; %s' % (where, witness(v),
                                                       why))
            elif v['verdict'] == 'UNKNOWN':
                ent.add(WARNING,
                        '%s: not in the call graph (a module\'s or '
                        'livepatch\'s replaceable? give its patch, module '
                        'source or build too)' % where)
            if v['indirect']:
                ent.add(NOTE, '%s: %d unresolved indirect calls in its region'
                        % (where, len(v['indirect'])))
        elif m['kind'] == 'arg-rewriter':
            # A replaceable's arguments are rewritten before its switch.
            v = R.rewriter(m['target'])
            m['reach'] = v
            where = 'map %s rewrites the arguments of %s' % (m['name'],
                                                           m['target'])
            if v['verdict'] == 'REFUSED':
                why = ('the kernel refuses it at attach time'
                       if v['builtin'] else
                       'its arg-rewritable comes from a module or '
                       'livepatch, so the kernel does NOT refuse it')
                ent.add(ERROR, '%s: REFUSED, %s; %s' % (where, v['reason'],
                                                       why))
            elif v['verdict'] == 'UNKNOWN':
                ent.add(WARNING,
                        '%s: not in the call graph (a module\'s or '
                        'livepatch\'s arg-rewritable? give its patch, '
                        'module source or build too)' % where)
    kfs = []
    for k in sorted(kf_users):
        v = R.verdict(k)
        info = dict(name=k, users=sorted(kf_users[k]), verdict=v['verdict'],
                    sets=v['sets'], witness=v['witness'])
        prot = refused_sets(v)
        if v['verdict'] in ('UNKNOWN', 'UNCHECKED'):
            info['class'] = v['verdict'].lower()
        elif prot and k in R.allow:
            info['class'] = 'side-action'
        elif v['verdict'] == 'REFUSED':
            info['class'] = 'writes-protected'
            ent.add(WARNING,
                    'kfunc %s (called by %s) writes %s and is no trusted '
                    'side action (KF_ZAPOS_TRUSTED): a state violation '
                    'through the trusted boundary; %s' %
                    (k, ', '.join(info['users']), ', '.join(
                        R.g.describe(s) for s in prot), witness(v)))
        elif k.startswith(DEFAULT):
            info['class'] = 'default'
        elif v['sets']:
            info['class'] = 'writes-recoverable'
        else:
            info['class'] = 'reads'
        kfs.append(info)
    ent['kfuncs'] = kfs
    return ent


# ---- module sources and objects ----

def defined_in_source(text):
    """(replaceables, {arg-rewritable: function}) that C @text defines."""
    adds = []
    for m in check_patch.REPLACEABLE_RE.finditer(text):
        n = m[1] or m[2] or m[3]
        if n not in adds:
            adds.append(n)
    rw = {}
    for m in REWRITABLE_RE.finditer(text):
        if m[3]:
            rw[m[3]] = m[3]
        else:
            rw[m[2]] = m[1]
    return adds, rw


def vet_adds(ent, R, adds, rw, who):
    """Verdicts on the replaceables and arg-rewritables @ent adds."""
    out = []
    for c in adds:
        v = R.verdict(DEFAULT + c)
        out.append(dict(replaceable=c, **v))
        if v['verdict'] == 'REFUSED':
            ent.add(ERROR, '%s adds replaceable %s, which %s (%s): the '
                    'kernel trusts %s and would let eBPF replace it' %
                    (who, c, 'chooses an action that reaches a '
                     'SEMANTICORDER set' if v['flags'] & reach.F_ACT
                     else 'is init code' if v['flags'] & reach.F_INIT
                     else 'reaches a protected or SEMANTICORDER set',
                     witness(v), who))
        elif v['verdict'] == 'UNKNOWN':
            ent.add(WARNING,
                    'replaceable %s: %s is not in the call graph' %
                    (c, DEFAULT + c))
        out[-1]['rewrite_reason'] = rewrite_error(ent, R, c,
                                                  v.get('rewrite'), who)
        if v['indirect']:
            ent.add(NOTE, 'replaceable %s: %d unresolved indirect calls in '
                    'its region' % (c, len(v['indirect'])))
    for name, fn in sorted(rw.items()):
        v = R.verdict(fn)
        r = R.g.order_verdict('rewrite', name) if R.g else None
        v = dict(v, rewrite=r, verdict='UNCHECKED' if not R.g else
                 'UNKNOWN' if r is None else
                 'REFUSED' if r['set'] else 'ALLOWED')
        out.append(dict(arg_rewritable=name, **v))
        out[-1]['rewrite_reason'] = rewrite_error(ent, R, name, r, who)
    ent['adds'] = out
    return out


def rewrite_error(ent, R, name, r, who):
    """An error if the order rule refuses an eBPF arg-rewriter of @name,
    which @who adds: the kernel trusts it, and would not. Returns the
    reason, or None."""
    if not r or not r['set']:
        return None
    why = R.g.order_text(r)
    ent.add(ERROR, '%s adds arg-rewritable %s, whose arguments %s: the '
            'kernel trusts %s and would let an eBPF arg-rewriter rewrite '
            'them' % (who, name, why, who))
    return why


def vet_uses(ent, R, uses):
    out = []
    for kind, c in uses:
        if kind in ('guard', 'arg-rewriter-guard'):
            v = dict(verdict='-', sets=[], witness=None)
        elif kind == 'arg-rewriter':
            v = R.rewriter(c)
        else:
            v = R.replaceable(c)
        out.append(dict(kind=kind, target=c, verdict=v['verdict'],
                        sets=v['sets'], witness=v['witness']))
        if kind == 'replacement' and v['verdict'] == 'REFUSED':
            ent.add(NOTE, 'replaces %s, which an eBPF policy could not '
                    '(%s): trusted module code' % (c, witness(v)))
    ent['uses'] = out


def check_module_source(path, R):
    ent = Entry(path, 'module-source')
    with open(path, errors='replace') as fh:
        raw = fh.read()
    text = reach.strip_c(raw)
    adds, rw = defined_in_source(text)
    vet_adds(ent, R, adds, rw, 'the module')
    uses = []
    for rx, kind in MOD_RE:
        for m in rx.finditer(text):
            if (kind, m[1]) not in uses and m[1] not in adds:
                uses.append((kind, m[1]))
    if MOD_DYNAMIC_RE.search(text):
        names = [n for n in STRING_RE.findall(raw)
                 if n in R.known or n in R.added]
        for n in names:
            if ('replacement', n) not in uses:
                uses.append(('replacement', n))
        ent.add(NOTE, 'attaches replacements to replaceables it looks up '
                'at run time%s' % (': by name, ' + ' '.join(names) if names
                                   else ' (a module parameter): any'))
    uses = [(k, c) for k, c in uses
            if not (k == 'uses' and any(c == x for kk, x in uses
                                        if kk != 'uses'))]
    vet_uses(ent, R, uses)
    obs = sorted(set(MOD_OBSERVER_RE.findall(text)))
    if obs:
        ent['observers'] = obs
    return ent


def check_ko(path, R):
    e = elf(path)
    mi = e.get_section_by_name('.modinfo')
    info = mi.data().split(b'\0') if mi else []
    klp = b'livepatch=Y' in info
    ent = Entry(path, 'livepatch' if klp else 'module')
    adds, rw, uses, fns = [], {}, [], []
    for s in e.get_section_by_name('.symtab').iter_symbols():
        n, defined = s.name, s['st_shndx'] != 'SHN_UNDEF'
        if n.startswith('oqueue_replaceable_desc_'):
            c = n[len('oqueue_replaceable_desc_'):]
            if defined:
                adds.append(c)
            else:
                uses.append(('uses', c))
        elif n.startswith('oqueue_arg_rewritable_desc_'):
            c = n[len('oqueue_arg_rewritable_desc_'):]
            if defined:
                rw[c] = c
            else:
                uses.append(('arg-rewriter', c))
        elif (klp and defined and s['st_info']['type'] == 'STT_FUNC'
              and n in R.vmlinux):
            fns.append(n)
    adds = sorted(set(adds))
    # Every replaceable is arg-rewritable too.
    rw = {k: v for k, v in rw.items() if k not in adds}
    vet_adds(ent, R, adds, rw,
             'the livepatch' if klp else 'the module')
    vet_uses(ent, R, sorted(set(uses)))
    if klp:
        vet_replaced(ent, R, sorted(set(fns)))
    return ent


REGION = {'REFUSED': 'reaches-protected', 'ALLOWED': 'no-protected-write',
          'ACTION': 'action'}


def vet_replaced(ent, R, fns):
    """The kernel functions a livepatch carries new versions of: @fns, but
    those not in vmlinux (new functions) and the instrumentation the
    replaceable macros generate for one of them (oqueue_switch_<fn>, ...)."""
    out = []
    for f in fns:
        if f.startswith(DEFAULT) or (R.vmlinux and f not in R.vmlinux):
            continue
        if f.startswith('oqueue_') and any(f.endswith('_' + g)
                                           for g in fns if g != f):
            continue
        v = R.verdict(f)
        # A direct writer is its own witness.
        direct = v['witness'][0] if v['flags'] & reach.F_DIRECT else None
        out.append(dict(function=f, region=REGION.get(v['verdict'],
                                                      v['verdict'].lower()),
                        sets=v['sets'], writes_protected=direct,
                        writes_protected_desc=direct and
                        R.g.describe(direct)))
        if direct:
            ent.add(WARNING,
                    'replaces %s, which writes %s itself: trusted code, '
                    'review it' % (f, R.g.describe(direct)))
    ent['replaces'] = out


# ---- livepatch source patches ----

def patch_files(patch):
    """{path: [changed lines of the patched file]} of @patch."""
    out = collections.defaultdict(list)
    for f in check_patch.parse_patch(patch):
        if not f['path']:
            continue
        for h in f['hunks']:
            n = h['n']
            for t, _ in h['lines']:
                if t == '+':
                    out[f['path']].append(n)
                    n += 1
                elif t == '-':
                    out[f['path']].append(n)
                else:
                    n += 1
    return out


def cmd_files(build, rel):
    """The .cmd files of @build's objects compiled from @rel, or from a file
    that includes it (unity builds such as kernel/sched/build_policy.c)."""
    d = os.path.join(build, os.path.dirname(rel))
    stem = os.path.splitext(os.path.basename(rel))[0]
    own = os.path.join(d, '.%s.o.cmd' % stem)
    if os.path.exists(own):
        return [own]
    out = []
    pat = re.compile(r'[\s/]%s\s' % re.escape(rel))
    for c in sorted(glob.glob(os.path.join(d, '.*.o.cmd'))):
        with open(c, errors='replace') as fh:
            if pat.search(fh.read()):
                out.append(c)
    return out


def compile_patched(build, srctree, texts, tmp):
    """Compile the objects of @build that the files in @texts ({path:
    patched text}) go into, with -fcallgraph-info, under @tmp: {original
    .ci: new .ci, with @tmp's paths replaced by @srctree's}."""
    srctree = os.path.realpath(srctree)
    for rel, t in texts.items():
        if not rel.endswith('.c'):
            raise ValueError('%s: only patches of .c files can be compiled '
                             'again; give a patched build to --reach' % rel)
        os.makedirs(os.path.dirname(os.path.join(tmp, rel)), exist_ok=True)
        with open(os.path.join(tmp, rel), 'w') as fh:
            fh.write(t)
    out = {}
    for rel in texts:
        cmds = cmd_files(build, rel)
        if not cmds:
            raise ValueError('%s: no object of %s is built from it' %
                             (rel, build))
        for c in cmds:
            with open(c) as fh:
                m = re.match(r'savedcmd_(\S+) := (.*)', fh.readline())
            obj, cmd = m.group(1), m.group(2)
            src = re.findall(r'(\S+\.c)(?=\s|$)', cmd)[-1]
            srel = os.path.relpath(os.path.realpath(src), srctree)
            new = os.path.join(tmp, srel)
            if not os.path.exists(new):
                shutil.copy(src, new)
            o = os.path.join(tmp, obj)
            os.makedirs(os.path.dirname(o), exist_ok=True)
            cmd = re.sub(r'-Wp,-MMD,\S+', '-Wp,-MMD,%s.d' % o, cmd)
            cmd = re.sub(r'(^|\s)-o\s+\S+', r'\1-o ' + o, cmd)
            i = cmd.rindex(src)
            cmd = (cmd[:i] + '-iquote %s %s' % (os.path.dirname(src), new) +
                   cmd[i + len(src):])
            r = subprocess.run(['bash', '-c', cmd], cwd=build,
                               capture_output=True, text=True)
            if r.returncode:
                raise ValueError('%s does not compile:\n%s' %
                                 (obj, r.stderr[-2000:]))
            ci = o[:-2] + '.ci'
            with open(ci) as fh:
                t = fh.read()
            with open(ci, 'w') as fh:
                fh.write(t.replace(os.path.realpath(tmp) + '/', srctree + '/'))
            out[os.path.realpath(os.path.join(build, obj[:-2] + '.ci'))] = ci
    return out


def patch_applies(srctree, patch, reverse=False):
    return subprocess.run(['patch', '-s', '-p1', '--dry-run', '-f', '-d',
                           srctree, '-i', os.path.abspath(patch)] +
                          (['-R'] if reverse else []),
                          capture_output=True).returncode == 0


def check_patch_file(path, reach_dirs, srctree, allow):
    ent = Entry(path, 'patch')
    check_patch.TREE = srctree
    try:
        v, why, _ = check_patch.check_annotate(path)
        if not v.startswith('PASS'):
            v2, why2, _ = check_patch.check_other(path)
            if v2 == 'PASS-move':
                v, why = v2, why2
            elif why2:
                why = why2
    except Exception as ex:		# its classification is best effort
        v, why = 'NEEDS-REVIEW', str(ex)
    ent['mechanical'] = v
    ent.add(NOTE, 'check-patch.py: %s%s' % (v, ': ' + why.split('\n')[0]
                                            if why and v != 'PASS-annotate'
                                            else ''))
    text = ''.join(l for f in check_patch.parse_patch(path)
                   for h in f['hunks'] for t, l in
                   ((t, l + '\n') for t, l in h['lines']) if t == '+')
    adds, rw = defined_in_source(reach.strip_c(text))
    changed = patch_files(path)
    if not reach_dirs:
        R = Reach(None)
        vet_adds(ent, R, adds, rw, 'the livepatch')
        return ent
    tmp = tempfile.mkdtemp(prefix='zapos-check-')
    try:
        if patch_applies(srctree, path):
            texts = check_reach.patched_sources(srctree, [path])
            repl = compile_patched(reach_dirs[0], srctree, texts, tmp)
        elif patch_applies(srctree, path, reverse=True):
            texts, repl = None, None	# the build carries it
        else:
            ent.add(ERROR, 'does not apply to %s' % srctree)
            return ent
        g = graph(reach_dirs, srctree, texts, repl)
    except (ValueError, subprocess.CalledProcessError) as ex:
        ent.add(ERROR, str(ex))
        return ent
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    R = Reach(g, reach_dirs[0], allow)
    vet_adds(ent, R, adds, rw, 'the livepatch')
    fns = set()
    for rel, lines in changed.items():
        fns |= set(check_reach.functions_at(g, rel, lines))
    fns -= {DEFAULT + c for c in adds}
    vet_replaced(ent, R, sorted(fns))
    return ent


def _patch_job(a):
    return check_patch_file(*a)


# ---- output ----

def guards_of(ents, oqueuefs=None):
    """The replaceables that have a decision or exit guard, and the policy
    names that have a guard, in @ents and in the oqueuefs at @oqueuefs."""
    fns, names = set(), set()
    for e in ents:
        for m in e.get('maps', ()):
            if m['kind'] == 'guard':
                fns.add(m['target'])
            elif m['kind'] == 'policy-guard' and m.get('policy'):
                names.add(m['policy'])
        for u in e.get('uses', ()):
            if u['kind'] == 'guard':
                fns.add(u['target'])
    if oqueuefs:
        with open(os.path.join(oqueuefs, 'guards')) as fh:
            for line in fh:
                w = line.split()
                if len(w) < 2:
                    continue
                if w[0] == 'policy':
                    names.add(w[1])
                elif w[0] in ('decision', 'exit'):
                    fns.add(w[1])
    return fns, names


def vet_guards(ent, fns, names, oqueuefs):
    """What oqueue.guards_required=1 would refuse of the eBPF object @ent."""
    where = 'the inputs' + (' or %s/guards' % oqueuefs if oqueuefs else '')
    policies = set()
    for m in ent.get('maps', ()):
        if m['kind'] in ('replacement', 'policy', 'arg-rewriter') and \
                m.get('policy'):
            policies.add(m['policy'])
        if m['kind'] == 'replacement' and m['target'] not in fns:
            ent.add(WARNING, 'map %s replaces %s, which no guard in %s '
                    'guards: oqueue.guards_required refuses it' %
                    (m['name'], m['target'], where))
    for p in sorted(policies):
        if p not in names and '*' not in names:
            ent.add(WARNING, 'policy %s: no guard of its name or of "*" in '
                    '%s: oqueue.guards_required refuses it' % (p, where))


def entry_verdict(ent):
    sev = {f['severity'] for f in ent['findings']}
    return ('VIOLATION' if ERROR in sev else
            'WARNING' if WARNING in sev else 'OK')


def summary(ent):
    parts = []
    for m in ent.get('maps', ()):
        if m['kind'] == 'replacement':
            parts.append('%s:%s' % (m['target'], m['reach']['verdict']))
        elif m['kind'] == 'arg-rewriter':
            parts.append('%s:%s(arg-rewriter)' % (m['target'],
                                                   m['reach']['verdict']))
        elif m['kind'] in ('guard', 'arg-rewriter-guard'):
            parts.append('%s:%s' % (m['target'], m['kind']))
        else:
            parts.append(m['kind'] + ('(%s)' % m['path'] if m.get('path')
                                      else ''))
    for a in ent.get('adds', ()):
        if 'replaceable' in a:
            parts.append('+%s:%s' % (a['replaceable'], a['verdict']))
        else:
            parts.append('+%s:%s(arg-rewritable)' % (a['arg_rewritable'],
                                                     a['verdict']))
    for u in ent.get('uses', ()):
        parts.append('%s:%s(%s)' % (u['target'], u['verdict'], u['kind']))
    bad = [k['name'] for k in ent.get('kfuncs', ())
           if k['class'] == 'writes-protected']
    if bad:
        parts.append('kfuncs!:' + ','.join(bad))
    return ' '.join(parts) or '-'


def print_entry(ent, out):
    print('%s: %s (%s)' % (ent['input'], entry_verdict(ent), ent['kind']),
          file=out)
    for m in ent.get('maps', ()):
        desc = m['kind'] + (' of ' + m['target'] if m['target'] else '')
        for k in ('policy', 'path', 'handle', 'thread'):
            if m.get(k):
                desc += ', %s %s' % (k, m[k])
        line = '    map %s: %s' % (m['name'], desc)
        if 'reach' in m:
            v = m['reach']
            line += '; %s; sets: %s' % (v['verdict'], fmt_sets(v['sets']))
            if v.get('reason'):
                line += '; ' + v['reason']
            if v.get('via'):
                line += '; added by ' + v['via']
        print(line, file=out)
        for p in m['programs']:
            print('        %s %s%s' % (p['member'], p['name'],
                                      ' -> ' + ', '.join(p['kfuncs'])
                                      if p['kfuncs'] else ''), file=out)
    for k in ent.get('kfuncs', ()):
        print('    kfunc %s: %s; sets: %s' % (k['name'], k['class'],
                                             fmt_sets(k['sets'])), file=out)
    for a in ent.get('adds', ()):
        what = ('replaceable ' + a['replaceable'] if 'replaceable' in a
                else 'arg-rewritable %s' % a['arg_rewritable'])
        print('    adds %s: %s; sets: %s' % (what, a['verdict'],
                                             fmt_sets(a['sets'])), file=out)
        if a.get('witness'):
            print('        ' + witness(a), file=out)
        if a.get('rewrite_reason'):
            print('        arg-rewriter: REFUSED, ' + a['rewrite_reason'],
                  file=out)
    for u in ent.get('uses', ()):
        print('    %s %s: %s; sets: %s' % (u['kind'], u['target'],
                                          u['verdict'], fmt_sets(u['sets'])),
              file=out)
    for r in ent.get('replaces', ()):
        print('    replaces %s: %s%s' % (
            r['function'], r['region'],
            '; writes %s itself' % r['writes_protected_desc']
            if r['writes_protected'] else ''), file=out)
    if ent.get('observers'):
        print('    observers/guards: ' + ', '.join(ent['observers']),
              file=out)
    for f in ent['findings']:
        print('    %s: %s' % (f['severity'], f['message']), file=out)


def print_table(ents, out):
    w = max([len(e['input']) for e in ents] + [6])
    print('\n%-*s  %-13s  %-9s  %s' % (w, 'POLICY', 'KIND', 'VERDICT',
                                       'DETAIL'), file=out)
    for e in ents:
        print('%-*s  %-13s  %-9s  %s' % (w, e['input'], e['kind'],
                                         entry_verdict(e), summary(e)),
              file=out)


def jsonable(x):
    if isinstance(x, (set, tuple)):
        return list(x)
    raise TypeError(type(x))


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split('\n\n')[0],
                                 usage=__doc__.split('\n\n')[1].strip(),
                                 epilog='The module docstring (pydoc '
                                 'scripts/zapos/check.py) describes each '
                                 'kind of INPUT and the report.')
    ap.add_argument('--reach', action='append', default=[], metavar='BUILD',
                    help='build directory of a CONFIG_ZAPOS_REACH kernel '
                    '(GCC, -fcallgraph-info: its .ci files); more add the '
                    '.ci files of out-of-tree code. Without it, inputs are '
                    'only parsed and get no verdicts')
    ap.add_argument('--srctree', metavar='DIR',
                    help='source tree BUILD was built from (default: '
                    'BUILD/source, else the one BUILD\'s Makefile names, '
                    'else .)')
    ap.add_argument('--strict', action='store_true',
                    help='make warnings errors (kfuncs writing protected '
                    'sets that are no trusted side action, replaceables '
                    'not in the call graph, livepatches replacing a '
                    'protected set\'s writer, --require-guards findings)')
    ap.add_argument('--json', action='store_true',
                    help='print the report as JSON')
    ap.add_argument('--allow', action='append', default=[], metavar='KFUNC',
                    help='treat KFUNC as a trusted side action '
                    '(KF_ZAPOS_TRUSTED)')
    ap.add_argument('-j', type=int, default=1, metavar='N',
                    help='build up to N patched call graphs at once (each '
                    'takes a few GB)')
    ap.add_argument('--why-refused', action='store_true',
                    help='with --reach: add the counts over all replaceables '
                    'and the review queue of scripts/zapos/check-reach.py '
                    '--why-refused (INPUT is then optional)')
    ap.add_argument('--require-guards', action='store_true',
                    help='report what oqueue.guards_required=1 would refuse')
    ap.add_argument('--oqueuefs', metavar='DIR',
                    help='with --require-guards: also count the guards that '
                    'DIR/guards (a mounted oqueuefs) lists')
    ap.add_argument('inputs', nargs='*', metavar='INPUT',
                    help='*.bpf.o, *.patch (livepatch source), *.ko or a '
                    'module source *.c')
    a = ap.parse_args(argv)
    if not a.inputs and not a.why_refused:
        ap.error('no INPUT')
    if a.why_refused and not a.reach:
        ap.error('--why-refused needs --reach')
    for d in a.reach:
        if not reach.ci_files([d]):
            print('check: no .ci files in %s (build with CONFIG_ZAPOS_REACH)'
                  % d, file=sys.stderr)
            return 2
    srctree = os.path.realpath(a.srctree or (srctree_of(a.reach[0])
                                             if a.reach else '.'))
    allow = kfunc_allow_list(srctree) | set(a.allow)
    kinds = collections.defaultdict(list)
    for p in a.inputs:
        if p.endswith('.patch'):
            kinds['patch'].append(p)
        elif p.endswith('.ko'):
            kinds['ko'].append(p)
        elif p.endswith('.c'):
            kinds['c'].append(p)
        elif is_bpf_object(p):
            kinds['bpf'].append(p)
        else:
            print('check: %s: not an eBPF object, patch, module or C '
                  'source' % p, file=sys.stderr)
            return 2
    ents = {}
    jobs = [(p, a.reach, srctree, allow)
            for p in kinds['patch']]
    if a.j > 1 and len(jobs) > 1:
        import multiprocessing
        with multiprocessing.get_context('fork').Pool(a.j) as pool:
            for p, e in zip(kinds['patch'], pool.map(_patch_job, jobs)):
                ents[p] = e
    else:
        for j in jobs:
            ents[j[0]] = _patch_job(j)
    rest = kinds['ko'] + kinds['c'] + kinds['bpf']
    g = (graph(a.reach, srctree) if a.reach and (rest or a.why_refused)
         else None)
    R = Reach(g, a.reach[0] if a.reach else None, allow)
    # Replaceables and arg-rewritables the patches add, for eBPF
    # replacements and arg-rewriters of them.
    for p in kinds['patch']:
        for x in ents[p].get('adds', ()):
            n = x.get('replaceable') or x.get('arg_rewritable')
            if x['verdict'] != 'UNKNOWN':
                R.added[n] = (p, x)
    for p in kinds['ko'] + kinds['c']:
        ents[p] = (check_ko if p.endswith('.ko') else
                   check_module_source)(p, R)
        for x in ents[p].get('adds', ()):
            R.added.setdefault(x.get('replaceable') or x.get('arg_rewritable'),
                               (p, x))
    for p in kinds['bpf']:
        ents[p] = check_bpf(p, R)
    if not a.reach:
        for e in ents.values():
            e.add(NOTE, 'no --reach: not checked against a call graph')
    if a.require_guards:
        try:
            fns, names = guards_of(ents.values(), a.oqueuefs)
        except OSError as ex:
            print('check: %s' % ex, file=sys.stderr)
            return 2
        for p in kinds['bpf']:
            vet_guards(ents[p], fns, names, a.oqueuefs)
    if a.strict:
        for e in ents.values():
            for f in e['findings']:
                if f['severity'] == WARNING:
                    f['severity'] = ERROR
    order = [ents[p] for p in a.inputs]
    queue = None
    if a.why_refused:
        import io
        buf = io.StringIO()
        queue = check_reach.why_refused(g, buf)
    if a.json:
        json.dump(dict(srctree=srctree, reach=a.reach, strict=a.strict,
                       trusted_kfuncs=sorted(allow),
                       policies=[dict(e, verdict=entry_verdict(e))
                                 for e in order],
                       **({} if queue is None else
                          dict(review_queue=queue))),
                  sys.stdout, indent=1, default=jsonable)
        print()
    else:
        for e in order:
            print_entry(e, sys.stdout)
        if order:
            print_table(order, sys.stdout)
        if queue is not None:
            print(('\n' if order else '') + buf.getvalue(), end='')
    return 1 if any(entry_verdict(e) == 'VIOLATION' for e in order) else 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
