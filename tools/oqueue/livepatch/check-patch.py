#!/usr/bin/env python3
"""Mechanical checker for zapOS livepatch source patches (opt-in).

usage: check-patch.py [--tree DIR] [--rev REV] [--reach BUILD]... [--reach-only] [-q]
                      PATCH...

For each patch it reads the pre-patch files from the kernel tree (the working
tree at --tree, default the tree this script is in, or `git show REV:path`
with --rev), applies the hunks itself, strips C comments, and classifies every change group (maximal run of +/- lines):

  include   : added `#include <linux/oqueue_replace.h>`            (allowed)
  comment   : only comments / whitespace change                    (allowed)
  signature : removed function signature -> added ZAPOS_REPLACEABLE_FN* macro
  other     : anything else                                        (=> not annotate-only)

PASS-annotate  iff every group is include/comment/signature, there is exactly
               one signature group, the macro's identity expansion (the
               !CONFIG_OQUEUE_FPROBE definition: `storage ret fname(params)`)
               is token-identical to the removed signature, and the next token
               is `{` (body untouched).
NEEDS-REVIEW   otherwise, with the reason; for patches that add a replaceable
               function with a body (extract), it reports mechanical evidence
               (is the body a verbatim move of removed tokens? what residual
               tokens differ at call sites?).

It proves only that the source diff is a signature-to-macro rewrite (or a
verbatim move); it does not prove the macro transparent, check the replacement's
contract, or cover compiler effects.

--reach BUILD (repeatable): also vet every replaceable the patch adds by the
ZAPOS reachability rule (scripts/zapos/check-reach.py, Documentation/trace/
oqueue.rst "ZAPOS tags"): an eBPF replacement may not replace a function that
writes a protected structure directly or through its callees. BUILD is a
directory with the .ci files of a CONFIG_ZAPOS_REACH build of the patched
code (after klp-build, the tree itself); the patch is applied in memory to
the tree's sources unless they already carry it. A replaceable that reaches
a protected set makes the patch REACH-REFUSED: eBPF replacements of it would
be refused, as the kernel refuses those of built-in replaceables.
--reach-only skips the annotate-only classification. Exit
status: 0 if every patch passes, 1 if any needs review or is refused.
"""
import re, sys, subprocess, os, collections, csv, glob

TREE = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "../../.."))
REV = None
INCLUDE = "#include <linux/oqueue_replace.h>"
QUALS = {"inline", "noinline", "noinline_for_stack", "__always_inline", "notrace", "__maybe_unused"}
MACROS = {"ZAPOS_REPLACEABLE_FN": "FN", "ZAPOS_REPLACEABLE_FN_VOID": "VOID",
          "ZAPOS_REPLACEABLE_FN_AS": "AS", "ZAPOS_REPLACEABLE_FN_VOID_AS": "VOID_AS"}

def git_show(path):
    if REV is None:
        with open(os.path.join(TREE, path)) as fh:
            return fh.read()
    return subprocess.run(["git", "-C", TREE, "show", f"{REV}:{path}"],
                          capture_output=True, text=True, check=True).stdout

def strip_comments(text):
    """Replace comments by spaces, keep newlines (line numbers stay valid)."""
    out, i, n = [], 0, len(text)
    while i < n:
        c = text[i]
        if text.startswith("/*", i):
            j = text.find("*/", i + 2); j = n if j < 0 else j + 2
            out.append("".join("\n" if ch == "\n" else " " for ch in text[i:j])); i = j
        elif text.startswith("//", i):
            j = text.find("\n", i); j = n if j < 0 else j
            out.append(" " * (j - i)); i = j
        elif c in "\"'":
            j = i + 1
            while j < n and text[j] != c:
                j += 2 if text[j] == "\\" else 1
            out.append(text[i:j + 1]); i = j + 1
        else:
            out.append(c); i += 1
    return "".join(out)

TOK = re.compile(r"[A-Za-z_]\w*|\d\w*|->|\S")
def toks(s): return TOK.findall(s)

def parse_patch(path):
    files, cur = [], None
    for line in open(path, errors="replace").read().split("\n"):
        if line.startswith("diff --git"):
            cur = {"path": None, "new": False, "hunks": []}; files.append(cur)
        elif cur is None: continue
        elif line.startswith("new file"): cur["new"] = True
        elif line.startswith("+++ b/"): cur["path"] = line[6:]
        elif line.startswith("--- ") or line.startswith("index "): pass
        elif line.startswith("@@"):
            m = re.match(r"@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@", line)
            cur["hunks"].append({"o": int(m[1]), "n": int(m[3]), "lines": []})
        elif cur["hunks"] and line and line[0] in " +-":
            cur["hunks"][-1]["lines"].append((line[0], line[1:]))
    return files

def apply(old_lines, hunks):
    new, pos = [], 0
    for h in hunks:
        start = h["o"] - 1
        new += old_lines[pos:start]; pos = start
        for t, s in h["lines"]:
            if t in " -":
                if old_lines[pos] != s: raise ValueError(f"context mismatch at line {pos+1}")
                pos += 1
            if t in " +": new.append(s)
    new += old_lines[pos:]
    return new

def groups(hunk):
    """Yield change groups with token-level old/new text, plus following context tokens."""
    g, res = None, []
    for t, s in hunk["lines"]:
        if t == " ":
            if g: g["after"] = s; res.append(g); g = None
        else:
            if g is None: g = {"rm": [], "add": [], "after": ""}
            g["rm" if t == "-" else "add"].append(s)
    if g: res.append(g)
    return res

def split_args(ts):
    args, depth, cur = [], 0, []
    for t in ts:
        if t in "([{": depth += 1
        if t in ")]}": depth -= 1
        if t == "," and depth == 0: args.append(cur); cur = []
        else: cur.append(t)
    if cur or args: args.append(cur)
    return args

def expand_identity(macro_toks):
    """Expand the macro as the !CONFIG_OQUEUE_FPROBE definition does."""
    name = macro_toks[0]
    kind = MACROS.get(name)
    if kind is None or macro_toks[1] != "(" or macro_toks[-1] != ")":
        raise ValueError(f"unrecognised macro form {name}")
    a = split_args(macro_toks[2:-1])
    storage = a[0]
    if kind == "FN":      fname, cname, ret, rest = a[1], a[1], a[2], a[3:]
    elif kind == "VOID":  fname, cname, ret, rest = a[1], a[1], [["void"]][0], a[2:]
    elif kind == "AS":    fname, cname, ret, rest = a[1], a[2], a[3], a[4:]
    else:                 fname, cname, ret, rest = a[1], a[2], ["void"], a[3:]
    if len(rest) % 2: raise ValueError("odd number of type/name arguments")
    params = []
    for i in range(0, len(rest), 2):
        params += rest[i] + rest[i + 1] + ([","] if i + 2 < len(rest) else [])
    if not params: params = ["void"]
    return storage + ret + fname + ["("] + params + [")"], fname[0], cname[0], kind

def norm_void(ts):
    return ["(", "void", ")"] if ts == ["(", ")"] else ts

def canon(ts):
    out = []
    for i, t in enumerate(ts):
        out.append(t)
    s = " ".join(out).replace("( )", "( void )")
    return s.split()

def check_annotate(patch):
    """Return (verdict, reason, info). verdict in PASS-annotate / NEEDS-REVIEW."""
    info = {"include": 0, "sig": 0, "added": 0, "removed": 0, "other": []}
    sig_notes = []
    for f in parse_patch(patch):
        if f["new"] or not f["path"]: return "NEEDS-REVIEW", "adds a new file", info
        old = git_show(f["path"]).split("\n")
        new = apply(old, f["hunks"])
        osn = strip_comments("\n".join(old)).split("\n")
        nsn = strip_comments("\n".join(new)).split("\n")
        for h in f["hunks"]:
            on, nn = h["o"] - 1, h["n"] - 1   # 0-based cursors
            # walk hunk lines tracking stripped text
            grp = None; items = []
            for t, s in h["lines"]:
                if t == " ": items.append((" ", osn[on], nsn[nn])); on += 1; nn += 1
                elif t == "-": items.append(("-", osn[on], s)); on += 1; info["removed"] += 1
                else: items.append(("+", nsn[nn], s)); nn += 1; info["added"] += 1
            i = 0
            while i < len(items):
                if items[i][0] == " ": i += 1; continue
                j = i
                while j < len(items) and items[j][0] != " ": j += 1
                grp = items[i:j]
                rm = [x[1] for x in grp if x[0] == "-"]; ad = [x[1] for x in grp if x[0] == "+"]
                raw_ad = [x[2] for x in grp if x[0] == "+"]
                nxt = toks(items[j][1]) if j < len(items) else []
                rt, at = toks(" ".join(rm)), toks(" ".join(ad))
                if not rt and any(r.strip() == INCLUDE for r in raw_ad) and all(
                        r.strip() in (INCLUDE, "") for r in raw_ad):
                    info["include"] += 1
                elif not rt and not at:
                    pass  # comment/whitespace only
                elif at and at[0] in MACROS:
                    try: exp, fname, cname, kind = expand_identity(at)
                    except ValueError as e: return "NEEDS-REVIEW", str(e), info
                    if not rt: return "NEEDS-REVIEW", "macro added without removing a signature (new function?)", info
                    if canon(exp) != canon(rt):
                        e2 = [t for t in canon(exp) if t not in QUALS]; r2 = [t for t in canon(rt) if t not in QUALS]
                        if e2 == r2:
                            dropped = sorted(set(canon(rt)) - set(canon(exp)))
                            sig_notes.append(f"qualifier changed {dropped}->{sorted(set(canon(exp))-set(canon(rt)))}")
                        else:
                            return "NEEDS-REVIEW", f"signature differs: old '{' '.join(rt)}' vs macro '{' '.join(exp)}'", info
                    if nxt[:1] != ["{"]: return "NEEDS-REVIEW", "macro not followed by '{'", info
                    if kind in ("AS", "VOID_AS") and fname not in rt: return "NEEDS-REVIEW", "fname mismatch", info
                    info["sig"] += 1
                    if kind.endswith("AS") and fname != cname: sig_notes.append(f"replaceable renamed {cname}")
                else:
                    info["other"].append((" ".join(rt)[:60], " ".join(at)[:60]))
                i = j
    if info["other"]:
        return "NEEDS-REVIEW", f"{len(info['other'])} non-annotate change group(s) (e.g. -'{info['other'][0][0]}' +'{info['other'][0][1]}')", info
    if info["sig"] != 1: return "NEEDS-REVIEW", f"{info['sig']} signature groups (expected 1)", info
    if any("qualifier" in n for n in sig_notes):
        return "PASS-annotate-q", "; ".join(sig_notes) + " (function-attribute hint changed; parameters/return/name identical)", info
    if sig_notes:
        return "PASS-annotate", "; ".join(sig_notes), info
    return "PASS-annotate", "", info

def check_annotate_wrap(patch):
    v, r, info = check_annotate(patch)
    note = ""
    return v, r, info

def extract_evidence(patch):
    """Mechanical evidence for patches that add a replaceable with a body."""
    rm_toks, add_toks, defs = [], [], []
    for f in parse_patch(patch):
        if f["new"] or not f["path"]: continue
        old = git_show(f["path"]).split("\n"); new = apply(old, f["hunks"])
        osn = strip_comments("\n".join(old)).split("\n"); nsn = strip_comments("\n".join(new)).split("\n")
        for h in f["hunks"]:
            on, nn = h["o"] - 1, h["n"] - 1
            for t, s in h["lines"]:
                if t == " ": on += 1; nn += 1
                elif t == "-": rm_toks += toks(osn[on]); on += 1
                else:
                    if s.strip() != INCLUDE: add_toks += toks(nsn[nn])
                    nn += 1
    # carve the new replaceable definition(s) out of add_toks
    body, i = [], 0; rest = []
    names = []
    while i < len(add_toks):
        if add_toks[i] in MACROS and i + 1 < len(add_toks) and add_toks[i + 1] == "(":
            d, j = 0, i + 1
            while True:
                d += add_toks[j] == "("; d -= add_toks[j] == ")"; j += 1
                if d == 0 or j == len(add_toks): break
            args = split_args(add_toks[i + 2:j - 1]); names.append(args[1][0])
            if j < len(add_toks) and add_toks[j] == "{":
                d, k = 0, j
                while True:
                    d += add_toks[k] == "{"; d -= add_toks[k] == "}"; k += 1
                    # A body the diff keeps partly as context is unbalanced.
                    if d == 0 or k == len(add_toks): break
                body += add_toks[j + 1:k - 1]; i = k; continue
            i = j; continue
        rest.append(add_toks[i]); i += 1
    return rm_toks, rest, body, names

def sub_find(hay, needle):
    n = len(needle)
    for i in range(len(hay) - n + 1):
        if hay[i:i + n] == needle: return i
    return -1

def strip_calls(ts, names):
    out, i = [], 0
    while i < len(ts):
        if ts[i] in names and i + 1 < len(ts) and ts[i + 1] == "(":
            d, j = 0, i + 1
            while True:
                d += ts[j] == "("; d -= ts[j] == ")"; j += 1
                if d == 0: break
            out.append("<CALL>"); i = j
        else: out.append(ts[i]); i += 1
    return out

def check_other(patch):
    rm, rest, body, names = extract_evidence(patch)
    if not names: return "NEEDS-REVIEW", "no replaceable macro found in patch", ""
    expr = [t for t in body if t not in ("return", ";")]
    verb = sub_find(rm, expr) >= 0 if expr else False
    calls = sum(1 for k in range(len(rest) - 1) if rest[k] in names and rest[k + 1] == "(")
    rest2 = strip_calls(rest, set(names))
    rm2 = list(rm)
    if verb:
        k = sub_find(rm2, expr); rm2 = rm2[:k] + ["<CALL>"] + rm2[k + len(expr):]
    c_rm, c_add = collections.Counter(rm2), collections.Counter(rest2)
    only_rm = sorted((c_rm - c_add).elements()); only_add = sorted((c_add - c_rm).elements())
    if not body and names:
        ev = f"new/annotated replaceable(s) {names} with no new body; call-site/other edits: removed {only_rm[:8]} added {only_add[:8]}"
        return "NEEDS-REVIEW", "changes beyond a signature rewrite; " + ev, ""
    ev = (f"new replaceable {names}, body '{' '.join(body)[:70]}'; body verbatim in removed code: {'yes' if verb else 'no'}; "
          f"{calls} call site(s); residual tokens removed={only_rm[:10]} added={only_add[:10]}")
    if verb and not only_rm and not only_add:
        return "PASS-move", "default body is a verbatim token move; call sites differ only by the call. " + ev, ""
    return "NEEDS-REVIEW", ev, ""

REPLACEABLE_RE = re.compile(
    r"\bZAPOS_REPLACEABLE_(?:"
    r"FN(?:_VOID)?_AS\s*\(\s*[\w ]*,\s*\w+\s*,\s*(\w+)|"
    r"FN(?:_VOID)?(?:_ATTRS|_ACT)?\s*\(\s*[\w ]*,\s*(\w+)|"
    r"(?:INLINE(?:_VOID)?|ALWAYS_INLINE_ACT|DEFINE(?:_VOID)?)\s*\(\s*(\w+))")

def check_reach(patch, builds):
    """(verdict, report) of the ZAPOS reachability rule on the replaceables
    @patch adds, from the call graph in @builds."""
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "check_reach", os.path.join(TREE, "scripts/zapos/check-reach.py"))
    cr = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cr)
    names, over = [], {}
    for f in parse_patch(patch):
        if not f["path"]: continue
        for h in f["hunks"]:
            for t, line in h["lines"]:
                if t == "+":
                    for m in REPLACEABLE_RE.finditer(strip_comments(line)):
                        n = m[1] or m[2] or m[3]
                        if n not in names: names.append(n)
        if f["new"]:
            over[f["path"]] = "\n".join(l for h in f["hunks"]
                                         for t, l in h["lines"] if t == "+")
            continue
        try:
            over[f["path"]] = "\n".join(apply(git_show(f["path"]).split("\n"),
                                              f["hunks"]))
        except (ValueError, IndexError, OSError):
            pass	# the tree already carries the patch
    if not names:
        return "PASS", "adds no replaceable"
    import io
    out = io.StringIO()
    ok = cr.check(builds, TREE, names, (), over, out)
    return ("PASS" if ok else "REACH-REFUSED"), out.getvalue().rstrip()

def main():
    global TREE, REV
    args = sys.argv[1:]
    quiet = False
    patches = []
    builds = []
    reach_only = False
    while args:
        a = args.pop(0)
        if a == "--tree": TREE = os.path.abspath(args.pop(0))
        elif a == "--rev": REV = args.pop(0)
        elif a == "--reach": builds.append(os.path.abspath(args.pop(0)))
        elif a == "--reach-only": reach_only = True
        elif a == "-q": quiet = True
        elif a in ("-h", "--help"): print(__doc__); return 0
        else: patches.append(a)
    if not patches:
        print(__doc__, file=sys.stderr); return 2
    bad = 0
    for p in patches:
        if reach_only:
            v, why = "PASS", ""
        else:
            v, why, _ = check_annotate(p)
        if not v.startswith("PASS"):
            v2, why2, _ = check_other(p)
            if v2 == "PASS-move": v, why = v2, why2
            elif why2: why = why2
        if not v.startswith("PASS"): bad += 1
        if not reach_only and (not quiet or not v.startswith("PASS")):
            print(f"{os.path.basename(p)}: {v}" + (f": {why}" if why and not v.startswith("PASS-annotate") else ""))
        if builds:
            rv, report = check_reach(p, builds)
            if rv != "PASS": bad += 1
            if not quiet or rv != "PASS":
                print(f"{os.path.basename(p)}: {rv}" + "".join(
                    "\n    " + l for l in report.split("\n") if l))
    return 1 if bad else 0

if __name__ == "__main__":
    sys.exit(main())
