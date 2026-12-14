#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""
Vet replaceable functions by the ZAPOS reachability rule:
an eBPF policy may not replace a function that writes a protected
structure, or one whose order is part of its contents (SEMANTICORDER),
directly or through its callees; nor rewrite the arguments of, or choose
the action consumed by, a function that reaches a SEMANTICORDER structure
(the order rule). The same analysis as the table the kernel checks at
attach time (scripts/zapos/reach.py), for functions the table does not
cover: a livepatch's or a module's replaceables, or a function about to be
made replaceable or arg-rewritable.

    scripts/zapos/check-reach.py [--srctree DIR] [--patch PATCH]...
                                [-c REPLACEABLE]... [-f FUNCTION]...
                                [-r ARG_REWRITABLE]... [--why-refused] CI...

CI: the .ci files (or directories holding them) of a build with
CONFIG_ZAPOS_REACH (-fcallgraph-info): the kernel's build directory and,
for a module or livepatch, its build directory too. --srctree is the source
tree they were built from (default .); --patch applies a source patch to
it in memory, for a tree the patch was reverted from after the build (as
klp-build leaves it). -c NAME checks replaceable NAME (its default,
oqueue_replaceable_NAME, is what a replacement replaces); -f NAME checks
function NAME as if it were made replaceable; -r NAME checks an eBPF
arg-rewriter of arg-rewritable NAME (a replaceable is one too).
--why-refused lists every replaceable refused only because of unreviewed
indirect or static calls in its region (the review queue for
scripts/zapos/indirect.txt), with the sites, the verdict counts over all
replaceables without and with that fail-closed rule, and the
arg-rewritables the order rule refuses.

For each -c or -f: REFUSED (reaches a protected or SEMANTICORDER set: the
set, its class and order, and a call path to its writer;
unresolved_indirect, the pseudo-set an unresolved indirect or static call
writes, with the site; init_text: init code, never called after boot, so
not in the kernel's table; for a replaceable of actions, its action
reaches a SEMANTICORDER set), ALLOWED, ACTION (a replaceable of actions
whose action the order rule allows: the kernel applies it) or UNKNOWN (not
in the call graph), the sets its region writes ("name(class[,order])": P,
R or C, and D for DERIVED, S for SEMANTICORDER), the order rule's verdict
on an arg-rewriter of it, and the indirect and static calls in its region
the graph cannot follow (to review by hand, in scripts/zapos/indirect.txt).
For each -r: the order rule's verdict, REFUSED (with the set and path, or
init_text) or ALLOWED. Exit status 1 if anything is REFUSED or UNKNOWN
(for -c and -f, the replacement's verdict; for -r, the arg-rewriter's).
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import reach  # noqa: E402

MAX_SITES = 20


def set_label(t):
    """A (set, class, order) of a verdict's sets as "name(C)", with the
    order if it is not FREE: "name(R,D)"."""
    s, c, o = t
    return '%s(%s%s)' % (s, c, '' if o == 'F' else ',' + o)


def verdict(g, name, best=None):
    """The verdict on function @name of reach.Graph @g, as a dict: name,
    verdict (REFUSED, ALLOWED, ACTION or UNKNOWN: not in the graph),
    flags (reach.F_*), sets [(set, class, order)] of its region, witness
    (set, [call path]) if it reaches a refused set (for a replaceable of
    actions, if its action reaches a SEMANTICORDER set), witness_desc (that
    set, described: "protected set X", "SEMANTICORDER set X (cache)"), site
    (the unresolved call at the end of the path, if the set is
    unresolved_indirect), unresolved_only (REFUSED only because of
    unresolved calls), indirect [unresolved indirect and static call sites
    in its region], rewrite (the order rule's verdict on an eBPF
    arg-rewriter of it, reach.Graph.order_verdict(), or None)."""
    q = g.query(name, best)
    if q is None:
        return dict(name=name, verdict='UNKNOWN', flags=0, sets=[],
                    witness=None, witness_desc=None, site=None,
                    unresolved_only=False, indirect=[], rewrite=None)
    fl = q['flags']
    wit, site, uonly = q['witness'], q['site'], q['unresolved_only']
    base = name
    if name.startswith(reach.REPLACEABLE_DEFAULT):
        base = name[len(reach.REPLACEABLE_DEFAULT):]
    if fl & reach.F_ACT:
        act = g.order_verdict('action', base)
        v = 'REFUSED' if act and act['set'] else 'ACTION'
        if v == 'REFUSED':
            wit, site = (act['set'], act['path']), act['site']
            uonly = act['set'] == reach.UNRESOLVED_SET
    elif fl & reach.F_PROTECTED:
        v = 'REFUSED'
    else:
        v = 'ALLOWED'
    ind = []
    if fl & reach.F_INDIRECT:
        ind = sorted({x for n in q['nodes'] for x in g.unresolved_in(n)})
    return dict(name=name, verdict=v, flags=fl,
                sets=[(s, g.sets[s][0], g.order[s]) for s in q['sets']],
                witness=wit if v == 'REFUSED' else None,
                witness_desc=(g.describe(wit[0]) if v == 'REFUSED' and wit
                              else None),
                site=site, unresolved_only=v == 'REFUSED' and uonly,
                indirect=ind, rewrite=g.order_verdict('rewrite', base))


def witness_text(v):
    """The reason a verdict @v of verdict() is REFUSED, as one line."""
    if not v.get('witness'):
        return ''
    s, path = v['witness']
    if s == reach.UNRESOLVED_SET:
        return ('reaches an unresolved indirect call at %s (set %s): %s' %
                (v['site'], s, ' -> '.join(path)))
    if s == reach.INIT_SET:
        return 'is init code, not called after boot: %s' % path[0]
    return 'reaches %s: %s' % (v.get('witness_desc') or 'protected set ' + s,
                               ' -> '.join(path))


def rewrite_text(g, r):
    """The order rule's verdict @r on an arg-rewriter, as one line."""
    if r is None:
        return 'UNKNOWN: no function of it is in the call graph'
    if not r['set']:
        return 'ALLOWED%s' % (' (order-allow.txt excuses %s)' %
                              ' '.join(r['allowed']) if r['allowed'] else '')
    return 'REFUSED, ' + g.order_text(r)


def replaceable_names(g):
    """The names of the replaceables whose defaults are in @g."""
    n = len(reach.REPLACEABLE_DEFAULT)
    return sorted({reach.base(x)[n:] for x in g.defs
                   if reach.base(x).startswith(reach.REPLACEABLE_DEFAULT)})


def functions_at(g, path, lines):
    """The names of the functions of @g defined in source file @path (as
    relative to the source tree) whose bodies hold one of @lines."""
    out = set()
    for x, (f, ln) in g.defs.items():
        if f != path:
            continue
        rng = g.src.body(f, ln)
        if rng and any(rng[0] <= l <= rng[1] for l in lines):
            out.add(reach.base(x))
    return sorted(out)


def graph(ci, srctree='.', overrides=None):
    """The reach.Graph of @ci; prints its indirect.txt warnings (stale
    entries, whose sites fail closed)."""
    config = reach.find_config(ci)
    g = reach.Graph(reach.ci_files(ci), srctree, overrides,
                    config=reach.read_config(config) if config else None)
    for w in g.warnings:
        if w.startswith(('indirect.txt', 'order-allow.txt')):
            print('check-reach: ' + w, file=sys.stderr)
    return g


def check(ci, srctree='.', replaceables=(), functions=(), overrides=None,
          out=sys.stdout, g=None, rewritables=()):
    """Prints a verdict per name; True if every replaceable and function
    may be replaced and every arg-rewritable may be rewritten. @g: the
    graph of @ci, if built already."""
    g = g or graph(ci, srctree, overrides)
    best = g.witnesses()
    ok = True
    names = [(reach.REPLACEABLE_DEFAULT + c, 'replaceable ' + c)
             for c in replaceables]
    names += [(f, f) for f in functions]
    for name, label in names:
        v = verdict(g, name, best)
        if v['verdict'] == 'UNKNOWN':
            print('%s: UNKNOWN: %s is not in the call graph' % (label, name),
                  file=out)
            ok = False
            continue
        if v['verdict'] == 'REFUSED':
            ok = False
        sets = ' '.join(set_label(s) for s in v['sets'])
        print('%s: %s; sets: %s' % (label, v['verdict'], sets or '-'),
              file=out)
        if v['witness']:
            print('    ' + witness_text(v), file=out)
        if v['unresolved_only']:
            print('    refused only because of unresolved calls: review '
                  'them in scripts/zapos/indirect.txt', file=out)
        print('    arg-rewriter: ' + rewrite_text(g, v['rewrite']), file=out)
        if v['flags'] & reach.F_INDIRECT:
            sites = v['indirect']
            print('    %d unresolved indirect or static calls in its region:'
                  % len(sites), file=out)
            for x in sites[:MAX_SITES]:
                print('        ' + x, file=out)
            if len(sites) > MAX_SITES:
                print('        ...', file=out)
    for m in rewritables:
        r = g.order_verdict('rewrite', m)
        if r is None or r['set']:
            ok = False
        print('arg-rewritable %s: %s' % (m, rewrite_text(g, r)), file=out)
    return ok


def why_refused(g, out=sys.stdout):
    """Prints the verdict counts over every replaceable of @g without and
    with the fail-closed rule, the replaceables refused only because of
    unresolved calls, with their sites (the review queue), and the
    arg-rewritables the order rule refuses. Returns the queue's names."""
    best = g.witnesses()
    before, after, queue = {}, {}, []
    for c in replaceable_names(g):
        v = verdict(g, reach.REPLACEABLE_DEFAULT + c, best)
        after[v['verdict']] = after.get(v['verdict'], 0) + 1
        b = 'ALLOWED' if v['unresolved_only'] else v['verdict']
        before[b] = before.get(b, 0) + 1
        if v['unresolved_only']:
            queue.append((c, v))
    fmt = lambda d: ', '.join('%s %d' % (k, d.get(k, 0))
                              for k in ('REFUSED', 'ALLOWED', 'ACTION'))
    print('replaceables without the fail-closed rule: %s' % fmt(before),
          file=out)
    print('replaceables with it: %s' % fmt(after), file=out)
    print('refused only because of unreviewed indirect or static calls: %d'
          % len(queue), file=out)
    for c, v in queue:
        print('replaceable %s: %d sites' % (c, len(v['indirect'])), file=out)
        for x in v['indirect']:
            print('    ' + x, file=out)
    rw = [(m, g.order_verdict(k, m)) for k, m in g.order_names()
          if k == 'rewrite']
    refused = [(m, r) for m, r in rw if r['set']]
    print('arg-rewritables the order rule refuses: %d of %d' %
          (len(refused), len(rw)), file=out)
    for m, r in refused:
        print('arg-rewritable %s: %s' % (m, g.order_text(r)), file=out)
    return [c for c, _ in queue]


def patched_sources(srctree, patches):
    """{path: text} of the files @patches change, applied to @srctree."""
    import subprocess
    import tempfile
    out = {}
    for p in patches:
        files = []
        with open(p, errors='replace') as fh:
            for l in fh:
                if l.startswith('+++ b/'):
                    files.append(l[6:].strip())
        with tempfile.TemporaryDirectory() as tmp:
            for f in files:
                src = out.get(f)
                if src is None:
                    path = os.path.join(srctree, f)
                    src = open(path).read() if os.path.exists(path) else ''
                os.makedirs(os.path.dirname(os.path.join(tmp, f)) or tmp,
                            exist_ok=True)
                with open(os.path.join(tmp, f), 'w') as fh:
                    fh.write(src)
            subprocess.run(['patch', '-s', '-p1', '-d', tmp, '-i',
                            os.path.abspath(p)], check=True)
            for f in files:
                with open(os.path.join(tmp, f)) as fh:
                    out[f] = fh.read()
    return out


def main(argv):
    srctree, patches, cons, fns, rws, ci = '.', [], [], [], [], []
    why = False
    it = iter(argv)
    for a in it:
        if a == '--srctree':
            srctree = next(it)
        elif a == '--patch':
            patches.append(next(it))
        elif a == '-c':
            cons.append(next(it))
        elif a == '-f':
            fns.append(next(it))
        elif a == '-r':
            rws.append(next(it))
        elif a == '--why-refused':
            why = True
        elif a in ('-h', '--help'):
            print(__doc__)
            return 0
        else:
            ci.append(a)
    if not ci or not (cons or fns or rws or why):
        print(__doc__, file=sys.stderr)
        return 2
    if not reach.ci_files(ci):
        print('check-reach: no .ci files in %s (build with CONFIG_ZAPOS_REACH)'
              % ' '.join(ci), file=sys.stderr)
        return 2
    over = patched_sources(srctree, patches) if patches else None
    g = graph(ci, srctree, over)
    ok = check(ci, srctree, cons, fns, over, g=g, rewritables=rws)
    if why:
        why_refused(g)
    return 0 if ok else 1


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
