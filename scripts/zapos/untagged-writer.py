#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0
"""
Best-effort check that every direct writer of a ZAPOS set carries a
ZAPOS_WRITES tag (<linux/zapos.h>): flags list operations and stores on a
declared set outside a function tagged ZAPOS_WRITES for that set. Callers
of a writer need no tag: the reachability table (<linux/zapos_reach.h>)
follows the call graph from the tagged writers.

    scripts/zapos/untagged-writer.py [DIR...]	(default: mm fs kernel)

Run from the top of the tree. Text matching, not a C parser (a Coccinelle
rule would be stricter; spatch was not available where this was written):

 - sets come from ZAPOS_PROTECTED/RECONSTRUCTIBLE/CACHE(name, type, member,
   ...) and tags from ZAPOS_WRITES(set, fn) anywhere under the scanned
   directories; the _VAR forms (name, symbol, ...) are not checked (a
   symbol has no member to match);
 - only files that mention the set's type are scanned for it;
 - a write is a list_add/del/move/replace/splice whose arguments name the
   member (->member or .member), or the set's element link (ELEMENT_LINKS
   below) in a function that also names the type; or a store to ->member
   (=, [..] =, rcu_assign_pointer, memcpy/memset);
 - functions are found by their definitions at column 0, including the
   ZAPOS_REPLACEABLE_*() forms.

Exit status 1 if anything is flagged. Findings are leads: a write through
an alias (a list head passed in, a pointer to the array) is missed, and a
same-named member of another type in the same file is a false positive.
The unchanged tree gives hundreds of findings, so the exit status says
little: to check a change, compare the output for the directories it
touches before and after it. A run over the default directories takes a
few minutes.
"""
import os
import re
import sys

# The field linking an element into the set, where it differs from the
# container's member: folio->lru for the LRU, task->thread_node for
# the thread list.
ELEMENT_LINKS = {'mm_lru': 'lru', 'kcore_threads': 'thread_node'}

SET_RE = re.compile(r'^ZAPOS_(PROTECTED|RECONSTRUCTIBLE|CACHE)\(\s*(\w+)\s*,\s*([\w ]+?)\s*,\s*(\w+)', re.M)
TAG_RE = re.compile(r'^ZAPOS_WRITES\(\s*(\w+)\s*,\s*(\w+)\s*\)', re.M)
LIST_OP = re.compile(r'\b(h?list_(?:add|add_tail|add_rcu|add_tail_rcu|del|del_init|del_rcu|move|move_tail|replace|replace_rcu|replace_init|splice|splice_init|splice_tail|splice_tail_init))\s*\(')
REPLACEABLE_DEF = re.compile(r'^ZAPOS_REPLACEABLE_(?:FN|FN_VOID|FN_ACT|FN_ATTRS|FN_VOID_ATTRS|DEFINE|DEFINE_VOID|INLINE|INLINE_VOID|ALWAYS_INLINE_ACT)\(\s*(\w*)\s*,?\s*(\w+)?')
REPLACEABLE_AS = re.compile(r'^ZAPOS_REPLACEABLE_FN(?:_VOID)?_AS\(\s*\w*\s*,\s*(\w+)')


def c_files(dirs):
    for d in dirs:
        for root, _, files in os.walk(d):
            for f in files:
                if f.endswith(('.c', '.h')):
                    yield os.path.join(root, f)


def functions(lines):
    """(name, first line, last line) of each function defined at column 0."""
    name, start, sig = None, None, []
    for i, line in enumerate(lines):
        if name is None:
            if sig and re.match(r'__(releases|acquires|must_hold)\b', line):
                sig.append(line)
            elif line[:1].isalpha() or line.startswith('__'):
                sig = [line]
                start = i
            elif sig and line[:1] in (' ', '\t') and not line.startswith('\t{'):
                sig.append(line)
            if line.startswith('{') and sig:
                text = ' '.join(sig)
                m = REPLACEABLE_AS.match(text)
                if m:
                    name = m.group(1)
                else:
                    m = REPLACEABLE_DEF.match(text)
                    if m:
                        # FN forms: (storage, name, ...); DEFINE/INLINE: (name, ...)
                        name = m.group(2) if text.startswith(('ZAPOS_REPLACEABLE_FN', )) and m.group(2) else m.group(1)
                    else:
                        m = re.search(r'(\w+)\s*\(', text)
                        name = m.group(1) if m else '?'
                sig = []
            elif not line.strip():
                sig = []
        elif line.startswith('}'):
            yield name, start, i
            name = None
    return


def args_of(text, pos):
    """The argument text of the call whose '(' is at text[pos]."""
    depth = 0
    for j in range(pos, len(text)):
        if text[j] == '(':
            depth += 1
        elif text[j] == ')':
            depth -= 1
            if not depth:
                return text[pos + 1:j]
    return text[pos + 1:]


def main():
    if any(a in ('-h', '--help') for a in sys.argv[1:]):
        print(__doc__.strip())
        return 0
    dirs = sys.argv[1:] or ['mm', 'fs', 'kernel']
    files = list(c_files(dirs + ['include/linux']))
    sets, tags = {}, set()
    for f in files:
        try:
            src = open(f, errors='replace').read()
        except OSError:
            continue
        for m in SET_RE.finditer(src):
            sets[m.group(2)] = (m.group(3).replace('struct ', '').strip(), m.group(4))
        for m in TAG_RE.finditer(src):
            s, fn = m.groups()
            tags.add((fn, s))
    print('sets: %s' % ', '.join('%s (%s.%s)' % (k, *v) for k, v in sorted(sets.items())))
    print('tags: %d' % len(tags))
    findings = 0
    for f in c_files(dirs):
        try:
            lines = open(f, errors='replace').read().split('\n')
        except OSError:
            continue
        text = '\n'.join(lines)
        for sname, (stype, member) in sets.items():
            if not re.search(r'\b%s\b' % re.escape(stype), text):
                continue
            link = ELEMENT_LINKS.get(sname)
            mem = r'(->|\.)%s\b' % member
            for fn, a, b in functions(lines):
                body = '\n'.join(lines[a:b + 1])
                hits = []
                for m in LIST_OP.finditer(body):
                    args = args_of(body, m.end() - 1)
                    if re.search(mem, args) or (link and re.search(r'(->|\.)%s\b' % link, args) and re.search(r'\b%s\b' % stype, body)):
                        hits.append(m.group(1))
                for m in re.finditer(r'%s\s*(\[[^\]]*\])?\s*=[^=]|rcu_assign_pointer\(\s*[^,]*%s|\bmem(cpy|set)\(\s*[^,]*%s' % (mem, mem, mem), body):
                    hits.append('store')
                if not hits or (fn, sname) in tags:
                    continue
                line = a + 1
                findings += 1
                print('UNTAGGED %s %s:%d %s: %s' % (sname, f, line, fn, ', '.join(sorted(set(hits)))))
    print('findings: %d' % findings)
    return 1 if findings else 0


if __name__ == '__main__':
    sys.exit(main())
