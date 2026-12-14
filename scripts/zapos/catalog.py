#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""
Generate the catalog of replaceable and arg-rewritable functions of
Documentation/trace/oqueue.rst ("Catalog of replaceables").

    scripts/zapos/catalog.py [--srctree DIR] [--update RST] BUILD

Finds every ZAPOS_REPLACEABLE_*() and ZAPOS_ARG_REWRITABLE_*() definition in
the source tree (built-in code, sample modules and the patches under
tools/oqueue/livepatch; the CONFIG_ZAPOS_TEST ones are left out), with the
file that defines it, its kind (decision: returns a value; void; action: a
replaceable of actions), the first sentence of the comment above its
definition (or above its ZAPOS_REPLACEABLE_DECLARE()) and the sentences of
that comment that state its context, locks or units. For the built-in ones
it adds the verdicts of scripts/zapos/check-reach.py over BUILD, the build
directory of a CONFIG_ZAPOS_REACH kernel: an eBPF replacement's (allowed,
refused with the set it reaches, or action) and an eBPF arg-rewriter's
(the order rule's). Verdicts depend on the tree and the configuration: the
text around the section names the configuration they come from.

Prints the section as reStructuredText, or with --update replaces the text
between the ".. catalog-begin" and ".. catalog-end" comments of RST.
"""
import argparse
import importlib.util
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import reach  # noqa: E402

_spec = importlib.util.spec_from_file_location(
    'check_reach', os.path.join(HERE, 'check-reach.py'))
check_reach = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(check_reach)

MACRO = re.compile(r'^\+?(ZAPOS_(?:REPLACEABLE|ARG_REWRITABLE)_[A-Z_]+)\(')
# Index of the name among a macro's arguments.
NAME_ARG = {
    'FN': 1, 'FN_VOID': 1, 'FN_ATTRS': 1, 'FN_VOID_ATTRS': 1, 'FN_ACT': 1,
    'FN_AS': 2, 'FN_VOID_AS': 2,
}
SKIP_FILES = ('kernel/zapos/test_replaceable.c',)
CONTEXT = re.compile(
    r'\b(held|hold|holds|IRQs? off|interrupts off|irqs disabled|sleep|'
    r'sleeps|atomic|context|locked|locks?|RCU|softirq|preempt\w*)\b')
UNITS = re.compile(
    r'\b(pages|bytes|ns|us|ms|jiffies|nanoseconds|microseconds|sectors|'
    r'blocks|percent|clamp\w*)\b')
PURPOSE_MAX = 140
LOOKBACK = 12
MACRO_PREFIXES = ('ZAPOS_', 'OQUEUE_', 'EXPORT_SYMBOL')
CONTEXT_MAX = 2
SENTENCE_MAX = 200


def macro_args(text, start):
    """The top-level arguments of the macro call whose '(' is at @start."""
    depth, cur, args, i = 0, [], [], start
    while i < len(text):
        c = text[i]
        if c == '(':
            depth += 1
            if depth > 1:
                cur.append(c)
        elif c == ')':
            depth -= 1
            if depth == 0:
                args.append(''.join(cur).strip())
                return args
            cur.append(c)
        elif c == ',' and depth == 1:
            args.append(''.join(cur).strip())
            cur = []
        else:
            cur.append(c)
        i += 1
    return args


def comment_above(lines, i, patch):
    """The text of the /* */ comment above line @i, or ''. Blank lines,
    preprocessor lines and a declaration between them (the enum of a
    replaceable of actions' actions) may separate them; a line that closes a
    function body does not. @patch: @lines are a patch's, each with a
    one-character prefix."""
    def strip(l):
        return l[1:] if patch else l
    j = i - 1
    while j >= 0 and i - j <= LOOKBACK:
        l = strip(lines[j]).rstrip()
        if l.endswith('*/'):
            break
        if l == '}' or l.startswith(MACRO_PREFIXES):
            return ''
        j -= 1
    else:
        return ''
    body = []
    while j >= 0:
        l = strip(lines[j])
        body.append(l)
        if l.lstrip().startswith('/*'):
            break
        j -= 1
    text = ' '.join(re.sub(r'^\s*(/\*+|\*/|\*)?', '', l).replace('*/', '')
                    for l in reversed(body))
    return re.sub(r'\s+', ' ', text).strip()


def sentences(text):
    return [s.strip() for s in re.split(r'(?<=[.;])\s+(?=[A-Z@(])', text)
            if s.strip()]


def curated(text):
    """The part of a comment that describes the replaceable: from
    "Replaceable:" on if it has one (a comment that predates the
    annotation describes the function first), else all of it."""
    m = re.search(r'Replaceable( of actions)?: ', text)
    return text[m.end():] if m else text


def purpose(text):
    s = sentences(curated(text))
    first = s[0] if s else ''
    if len(first) > PURPOSE_MAX:
        first = first[:PURPOSE_MAX].rsplit(' ', 1)[0] + ' ...'
    word = first.split(' ', 1)[0]
    if '_' in word or '(' in word:
        return first
    return first[:1].upper() + first[1:]


def context(text):
    """The sentences of a comment, after its purpose, that state the
    context or locks (first) or the units: at most CONTEXT_MAX."""
    s = [x for x in sentences(curated(text))[1:] if len(x) <= SENTENCE_MAX]
    ctx = [x for x in s if CONTEXT.search(x)]
    units = [x for x in s if UNITS.search(x) and x not in ctx]
    out = ctx[:1] + units[:1]
    out += ctx[1:CONTEXT_MAX + 1 - len(out)]
    return ' '.join(out[:CONTEXT_MAX])


def find_defs(srctree):
    files = subprocess.run(
        ['git', 'grep', '-l', '-E',
         r'^\+?ZAPOS_(REPLACEABLE|ARG_REWRITABLE)_', '--',
         ':!Documentation', ':!scripts', ':!tools/testing'],
        cwd=srctree, text=True, capture_output=True, check=True
    ).stdout.split()
    defs = {}
    for f in sorted(files):
        if f in SKIP_FILES:
            continue
        lines = open(os.path.join(srctree, f), errors='replace').read() \
            .split('\n')
        text = '\n'.join(lines)
        offs, o = [], 0
        for l in lines:
            offs.append(o)
            o += len(l) + 1
        for i, l in enumerate(lines):
            m = MACRO.match(l)
            if not m:
                continue
            macro = m.group(1)
            rw = macro.startswith('ZAPOS_ARG_REWRITABLE_')
            kind_part = macro.split('_', 2)[2]
            if rw:
                kind_part = macro[len('ZAPOS_ARG_REWRITABLE_'):]
            args = macro_args(text, offs[i] + m.end(1))
            idx = NAME_ARG.get(kind_part, 0)
            if idx >= len(args):
                continue
            name = args[idx]
            kind = ('action' if kind_part.endswith('ACT') else
                    'void' if 'VOID' in kind_part else 'decision')
            declare = kind_part.startswith('DECLARE')
            where = ('livepatch' if f.endswith('.patch') else
                     'sample' if f.startswith('samples/') else 'builtin')
            cmt = comment_above(lines, i, f.endswith('.patch'))
            e = defs.setdefault(name, dict(name=name, kind=kind, file=None,
                                           where=where, comment='',
                                           declared=False,
                                           rw_only=rw))
            if not declare and (e['file'] is None or
                                kind_part.startswith('INLINE') and
                                not kind_part.startswith('INLINE_DEFINE')):
                if e['file'] is None or where == 'builtin':
                    e['file'], e['where'] = f, where
            if cmt and (not e['comment'] or not declare and e['declared']):
                e['comment'] = cmt
                e['declared'] = declare
    out = []
    for e in defs.values():
        if e['file'] is None:
            print('catalog: %s is only declared; left out' % e['name'],
                  file=sys.stderr)
            continue
        out.append(e)
    return out


def verdicts(g, best, name):
    """The verdicts on an eBPF replacement and an eBPF arg-rewriter of
    replaceable @name in reach.Graph @g (@best: g.witnesses())."""
    v = check_reach.verdict(g, reach.REPLACEABLE_DEFAULT + name, best)
    if v['verdict'] == 'UNKNOWN':
        r = g.order_verdict('rewrite', name)
        if r is None:
            return 'not in this build', 'not in this build'
        return 'n/a', ('allowed' if not r['set'] else 'refused: ' + r['set'])
    rep = v['verdict'].lower()
    if v['verdict'] == 'REFUSED' and v['witness']:
        rep += ': ' + v['witness'][0]
    r = v['rewrite']
    rw = ('unknown' if r is None else
          'allowed' if not r['set'] else 'refused: ' + r['set'])
    return rep, rw


def cell(s):
    """@s as the text of a csv-table cell: @args as literals, and the
    characters reStructuredText or CSV would take as markup escaped."""
    s = s.replace('\\', '\\\\').replace('`', "'")
    s = re.sub(r'([*|])', r'\\\1', s)
    s = re.sub(r'(?<![\w@])@(\w+)', r'``\1``', s)
    return '"%s"' % (s or '-').replace('"', '""')


def lit(s):
    """@s, a name or a path, as a csv-table cell holding a literal."""
    return '"``%s``"' % s


def table(rows, cols, widths):
    """A csv-table of @rows (lists of cell() strings) under @cols."""
    out = ['.. csv-table::',
           '   :header: ' + ', '.join('"%s"' % c for c in cols),
           '   :widths: ' + ' '.join(str(w) for w in widths), '']
    out += ['   ' + ', '.join(r) for r in rows]
    out.append('')
    return out


def emit(defs, g):
    """The tables of the built-in replaceables and of the others."""
    best = g.witnesses()
    builtin = sorted((e for e in defs if e['where'] == 'builtin'),
                     key=lambda e: (e['file'], e['name']))
    rows = []
    for e in builtin:
        rep, rw = verdicts(g, best, e['name'])
        rows.append([lit(e['name']), lit(e['file']),
                     cell(e['kind']), cell(rep), cell(rw),
                     cell(purpose(e['comment'])),
                     cell(context(e['comment']))])
    out = table(rows, ['Name', 'File', 'Kind', 'eBPF replacement',
                       'eBPF arg-rewriter', 'Purpose', 'Context and units'],
                [14, 14, 6, 12, 10, 26, 18])
    other = sorted((e for e in defs if e['where'] != 'builtin'),
                   key=lambda e: (e['where'], e['file'], e['name']))
    orows = [[lit(e['name']), lit(e['file']),
              cell('arg-rewritable' if e['rw_only'] else e['kind']),
              cell(purpose(e['comment']))] for e in other]
    return out, table(orows, ['Name', 'File', 'Kind', 'Purpose'],
                      [20, 34, 10, 36])


def main(argv):
    ap = argparse.ArgumentParser(
        description='Generate the replaceable catalog of '
        'Documentation/trace/oqueue.rst from the source tree and the '
        'reachability verdicts of a CONFIG_ZAPOS_REACH build.')
    ap.add_argument('build', metavar='BUILD',
                    help='build directory of a CONFIG_ZAPOS_REACH kernel '
                    '(its .ci files)')
    ap.add_argument('--srctree', default='.',
                    help='source tree BUILD was built from (default .)')
    ap.add_argument('--update', metavar='RST',
                    help='replace the text between ".. catalog-begin" and '
                    '".. catalog-end" in RST instead of printing it')
    a = ap.parse_args(argv)
    defs = find_defs(a.srctree)
    g = check_reach.graph([a.build], a.srctree)
    built, other = emit(defs, g)
    text = '\n'.join(
        ['.. catalog-begin', '',
         '.. Generated by scripts/zapos/catalog.py; do not edit by hand.', ''] +
        built +
        ['Replaceables and arg-rewritables that sample modules define, and '
         'those the livepatches under ``tools/oqueue/livepatch`` add. The '
         'running kernel does not check eBPF replacements or arg-rewriters '
         'of them; ``check.py`` and ``check-patch.py --reach`` do.', ''] +
        other + ['.. catalog-end'])
    if not a.update:
        print(text)
        return 0
    doc = open(a.update).read()
    b, e = doc.index('.. catalog-begin'), doc.index('.. catalog-end')
    doc = doc[:b] + text + doc[e + len('.. catalog-end'):]
    open(a.update, 'w').write(doc)
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
