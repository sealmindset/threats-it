#!/usr/bin/env python3
"""The in-scope gate, at build time (references/in-scope.md): fail when a counted item lacks gate evidence.

  python3 -I check_scope.py <project>

No asset, indicator or identity counts in a VEX statement (its lists and its text), a headline figure, an
incident-response answer, a message or a sentence of the published documents unless data/derived/scope.json holds it
and in_scope.py classifies it CONFIRMED. What was exposed inside the window may be stated as exposed then, from the
ledger. Also refuses a scope-classified.json or scope.md that is not what in_scope.py writes from the ledger (a hand
edit), and a ledger that does not hold. Exit 0 when every rule holds, 1 with each failure listed. Offline: saved files
only.

A credential readable in clear text (references/clear-text.md) is its own finding: a clear-text item is refused in a VEX
statement, in the threat's answers and in a message's assets, identities or indicators; it is listed only under
clear_text, on the clear-text question and in a precaution message. A sentence that says "readable in clear text"
counts the clear-text set, and one that calls it exposed, compromised, stolen, leaked or breached is refused: the word
for it is "readable in clear text".

The sentence check is a backstop for prose, not a parser. It reads a count written in digits, with commas, in bold or
code, as a number word (up to twenty, and the tens), before its noun ("7 hosts") or after it ("Hosts affected: 7"),
and in tables column by column; it holds the number to the count of the kind its noun names. Not read as ours: a
clause about the threat in the world ("compromised 400 servers worldwide", "the vendor said") and an attacker's
hypothetical ("if", "an attacker who"). A count carried across two sentences ("We found 7 servers. All are
affected.") is not caught: the lists above are the gate.
"""
import glob
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import in_scope as S  # noqa: E402
import check_local as CL  # noqa: E402  (its DOCS: the documents a run publishes)

NOUNS = {
    "asset": r"hosts?|servers?|machines?|computers?|devices?|endpoints?|PCs?|VMs?|virtual machines?|workstations?|"
             r"laptops?|Macs?|instances?|assets?|nodes?|clusters?|containers?|databases?|workloads?|sites?|apps?|"
             r"applications?",
    "indicator": r"(?:IP )?addresses|IPs|domains?|indicators?|URLs?",
    "identity": r"storage accounts?|accounts?|identit(?:y|ies)|credentials?|secrets?|(?:API )?keys?|tokens?|"
                r"(?:service )?principals?|users?|apps?|applications?|subscriptions?|grants?|role assignments?|readers?",
    "code": r"repositor(?:y|ies)|repos?|lockfiles?|codebases?",
}
# Affected in code (a lockfile at the default branch head, references/in-scope.md) is said with these words only:
# nothing in a lockfile shows the code runs, is reached or was used
CODE_WORDS = {"affected", "vulnerable", "unfixed", "unpatched"}
NOUN = "(?:" + "|".join(NOUNS.values()) + ")"
KIND_OF = {k: re.compile(r"(?:" + v + r")", re.I) for k, v in NOUNS.items()}
NOUN_IN = re.compile(r"\b(" + NOUN + r")\b", re.I)
WORDS = {w: i for i, w in enumerate("zero one two three four five six seven eight nine ten eleven twelve thirteen "
                                    "fourteen fifteen sixteen seventeen eighteen nineteen twenty".split())}
WORDS.update({"thirty": 30, "forty": 40, "fifty": 50, "sixty": 60, "seventy": 70, "eighty": 80, "ninety": 90})
NUM = r"(\d{1,3}(?:,\d{3})+|\d+|" + "|".join(sorted(WORDS, key=len, reverse=True)) + r")"
AFFECT_RX = (r"affected|exposed|vulnerable|unfixed|unpatched|at risk|exploitable|exploited|compromised|contacted|"
             r"impacted|leaked|breached|stolen|infected|affects?|below\b[^.|]{0,40}?\bfix\w*|needs? the fix|"
             r"not (?:yet )?fixed|running an affected")
AFFECT = re.compile(r"\b(" + AFFECT_RX + r")\b", re.I)
# Between a number and its noun: describing words ("7 IIS web servers", "1 of 7 hosts"), never a verb ("12 projects
# use the affected app" counts no app)
VERB = (r"(?:use|uses|used|using|are|is|was|were|be|been|being|have|has|had|run|runs|ran|running|that|which|who|"
        r"where|when|while|can|could|may|might|will|would|should|must|do|does|did|reach|reaches|reached|see|saw|seen|"
        r"show|shows|showed|contain|contains|hold|holds|affects?)\b")  # "7 affected servers" is a count; "affects" a verb
COUNT = re.compile(r"(?<![\w.,/-])" + NUM + r"\+?\s+(?:(?!" + VERB + r")[A-Za-z0-9.'’()/+-]+\s+){0,4}?(" + NOUN + r")\b",
                   re.I)
COUNT_AFTER = re.compile(r"\b(" + NOUN + r")\b[^.\d|:=\n]{0,40}?[:=]\s*" + NUM + r"(?![\w,]*\d)", re.I)
BARE = re.compile(r"(?<![\w.,/-])(\d{1,3}(?:,\d{3})+|\d+)(?![\w.,]*\w)")
NEGATED = re.compile(r"(?:\b(?:not|never|no longer|none(?:\s+of\s+them)?(?:\s+(?:is|are|was|were))?)|n['’]t)"
                     r"(?:\s+(?:been|yet|be|being|all))?\s+$", re.I)
CLASS_WORDS = {S.LISTED: re.compile(r"not confirmed", re.I), S.OUT: re.compile(r"not in scope", re.I),
               S.NA: re.compile(r"not assessed|needs? (?:their |its )?owner(?:'s)? confirmation", re.I)}
# A credential readable in clear text (owner, 2026-12-11): counted against the clear-text set, and never called exposed
CLEAR = re.compile(r"\b(?:readable\s+)?in\s+(?:clear|plain)[\s-]?text\b|\bclear[\s-]text\b", re.I)
CT_WORD = "readable in clear text"
EXPOSE = re.compile(r"\b(exposed|compromised|stolen|leaked|breached|exploited)\b", re.I)
CT_NOUN = re.compile(r"(?<![\w.,/-])" + NUM + r"\+?\s+(?:(?!" + VERB + r")[A-Za-z0-9.'’()/+-]+\s+){0,4}?"
                     r"(passwords?|connection strings?|named values?|literals?|places?|values?|credentials?|secrets?|keys?|"
                     r"tokens?)\b", re.I)
# A cell that opens with one of the run's own labels names an item, it does not label a count: "TM20 Misuse of a stolen
# key ...", "P1 Request filter", "CT-004". Its words neither count the row's numbers nor call the row's labels anything.
TITLE = re.compile(r"^\s*(?:\*\*)?[A-Z]{1,3}-?\d{1,3}(?:\*\*)?(?=\s*$|\s*[:—–-]\s|\s+(?:\*\*)?[A-Z])")
# A value cell: a count and little else ("7", "7 of 30", "3 (2 disabled)"). A longer cell is prose and read as prose.
VALUE_WORDS = 6
CLAUSE = re.compile(r";|\s[—–]\s|\s-\s|,\s+(?:and|but|while|whereas|unlike|except)\s", re.I)
# A clause that goes on about the same items ("We found 7 hosts — all of them affected")
ANAPHOR = re.compile(r"^\s*(?:all|each|every|both|they|these|those|which|of which|most|some|many|half|of them)\b", re.I)
# The threat in the world, not our estate; an attacker's hypothetical
OUTSIDE = re.compile(r"\b(?:worldwide|globally|in the wild|internet-wide|across (?:its|their) customers|"
                     r"(?:its|their) customers|other organi[sz]ations|victims?|according to|the (?:vendor|campaign|"
                     r"attackers?|actor|researchers?|advisory|report) (?:said|says|reported|reports|states|stated|"
                     r"claimed|claims|compromised|exploited|breached|hit|targeted))\b", re.I)
HYPO = re.compile(r"\b(?:if|an attacker|attackers? (?:who|that|with)|an adversary|suppose|hypothetical(?:ly)?)\b", re.I)
# A number just after one of these is a version, part of a name ("Windows 11", "Server 2016", "UEK R7", "Phase 2")
PRODUCT = set("""windows server exchange office sql ubuntu debian rhel oracle linux macos ios android java python node iis
php kernel uek ol el centos rocky alma suse sles fedora chrome edge firefox outlook sharepoint teams studio framework net
release version build patch update edition gen generation tier phase part step stage level wave round batch r v
sonoma ventura monterey sequoia tahoe""".split())
STRIP = [re.compile(p) for p in (r"`[^`]*`", r"\bCVE-\d{4}-\d+\b", r"\b\d{4}-\d{2}-\d{2}(?:[T ][\d:.]+Z?)?\b",
                                 r"\b\d+(?:\.\d+){1,}\b", r"\b\d{1,2}:\d{2}\b")]
# The run's published documents but the gate's own and the vendor assessment's (they count the vendor's own incidents;
# check_tpra.py holds an exposure of ours to tenant evidence)
DOCS = [d for d in CL.DOCS if d not in {"scope", "tpra", "vendor-questions", "conditions"}]


def num(x):
    x = x.lower().replace(",", "")
    return WORDS[x] if x in WORDS else int(x)


def affect_words(text):
    """Every affected-word in the text that is not negated ("not affected", "aren't exposed", "none affected")."""
    return [m.group(0) for m in AFFECT.finditer(text) if not NEGATED.search(text[max(0, m.start() - 30):m.start()])]


def affects(text):
    w = affect_words(text)
    return w[0] if w else None


def clean(text):
    t = re.sub(r"`\s*(\d[\d,]*)\s*`", r"\1", text)          # `7` is a count
    for rx in STRIP:
        t = rx.sub(" ", t)
    return re.sub(r"\*\*|__|(?<!\w)\*|\*(?!\w)", "", t)      # **7** is a count


def kinds_of(noun):
    return {k for k, rx in KIND_OF.items() if rx.fullmatch(noun)}


def cells(row):
    return [c.strip() for c in row.strip().strip("|").split("|")]


def units(text):
    """(text, header) for each sentence of prose and each table row. Hard-wrapped lines are one paragraph; a table
    row carries the cells of its table's header row."""
    text = re.sub(r"```.*?```", " ", text, flags=re.S)
    out, para, header, prev = [], [], None, None

    def flush():
        if para:
            for s in re.split(r"(?<=[.!?])\s+(?=[A-Z0-9(*`\"'])", " ".join(para)):
                if s.strip():
                    out.append((s, None))
            para.clear()
    for line in text.splitlines():
        st = line.strip()
        if st.startswith("|"):
            flush()
            if re.match(r"^\|?\s*:?-{3,}", st):
                header = cells(prev) if prev and prev.strip().startswith("|") else None
            else:
                out.append((st, header))
            prev = line
            continue
        header = None
        if not st or re.match(r"^(?:[-*+]\s|\d+[.)]\s|#)", st):
            flush()
        if st:
            para.append(st)
        prev = line
    flush()
    return out


def column_class(h):
    """The gate's class a table column holds: only a header that is exactly a class name ("New not assessed" in a
    threat model's table is the model's own verdict, not the gate's)."""
    h = re.sub(r"[*_`]", "", h).strip().lower()
    return {"confirmed": S.CONFIRMED, "listed": S.LISTED, "not confirmed": S.LISTED, "listed, not confirmed": S.LISTED,
            "not in scope": S.OUT, "not assessed": S.NA}.get(h)


def load(p, default=None):
    try:
        return json.load(open(p, encoding="utf-8"))
    except (OSError, ValueError):
        return default


def gates(project):
    """{question id: "asset" | "indicator" | "exposed"} for the questions whose YES counts something: the standard
    questions by their key, the head's `questions` and `extra` by their own id (an extra question has no key)."""
    ref = (load(os.path.join(HERE, "..", "references", "ir-questions.json"), {}) or {}).get("questions") or []
    by_key = {q.get("key"): q.get("gate") for q in ref if q.get("key")}
    out = {q.get("id"): q["gate"] for q in ref if q.get("gate")}
    head = load(os.path.join(project, "data", "derived", "ir-head.json"), {}) or {}
    for q in (head.get("questions") or []) + (head.get("extra") or []):
        g = q.get("gate") or (by_key.get(q["key"]) if q.get("key") else None)
        if g and q.get("id"):
            out[q["id"]] = g
    return out


def ct_facets(item_id):
    """A clear-text place's id is object|path|rule (cleartext.py): the facets a part of the set is counted by."""
    obj, _, rest = str(item_id).partition("|")
    path, _, rule = rest.rpartition("|")
    m = re.match(r"(?i)(/subscriptions/[^/]+/resourcegroups/[^/]+/providers/[^/]+/[^/]+/[^/]+)(.*)", obj)
    top, child = (m.group(1), m.group(2)) if m else (obj, "")
    segs = [x for x in child.split("/") if x]
    d = re.search(r"\b(request|response)\b", path)
    return {"rule": rule, "place": segs[-2] if len(segs) >= 2 else "", "top": top.lower(), "object": obj.lower(),
            "direction": d.group(1) if d else ""}


class Ledger:
    """What a count may be, from the classified ledger: per set and class, per kind, and which labels are not live."""

    def __init__(self, rows, T):
        self.rows, self.T = rows, T
        self.kinds = {s: {r["kind"] for r in rows if s in r["sets"]} for s in T}
        live = {x for r in rows if r["class"] == S.CONFIRMED for x in (r["label"], r["id"])}
        self.dead = {}
        for r in rows:
            for x in (r["label"], r["id"]):
                if x not in live and len(x) >= 4 and re.search(r"[\d_.:-]|[A-Z].*[A-Z]", x):
                    self.dead.setdefault(x, r)
        self.spaced = {x: r for x, r in self.dead.items() if " " in x}
        # The parts of the clear-text set the ledger gives (1.21.2): the CONFIRMED places by rule, by kind of place and by
        # direction (request, response), and how many resources and objects each part, and the whole, is on.
        # "6 are values stored in plain text, on 5 instances" counts a part, not the set.
        facets = [ct_facets(r["id"]) for r in rows if r["kind"] == "clear-text" and r["class"] == S.CONFIRMED]
        self.ct_parts = set()
        for g in [facets] + [[f for f in facets if f[k] == v] for k in ("rule", "place", "direction") for v in {f[k] for f in facets}]:
            if g:
                self.ct_parts |= {len(g), len({f["top"] for f in g}), len({f["object"] for f in g})}

    def counts(self, cls, kinds):
        got = {0}
        for s, t in self.T.items():
            if self.kinds[s] & kinds:
                got.add(t[cls])
        for k in kinds:
            got.add(sum(1 for r in self.rows if r["kind"] == k and r["class"] == cls))
        return got

    def then(self):
        got = {t.get("exposed_then", 0) for s, t in self.T.items() if "identity" in self.kinds[s]}
        return got | {sum(1 for r in self.rows if r.get("exposed_then"))}

    def totals(self, kinds):
        return {t["total"] for s, t in self.T.items() if self.kinds[s] & kinds}

    def any_class(self, cls):
        return {0} | {t[cls] for t in self.T.values()} | {sum(1 for r in self.rows if r["class"] == cls)}


class Checker:
    def __init__(self, Lg, fail, have):
        self.Lg, self.fail, self.have = Lg, fail, have

    def allowed(self, kinds, named=(), words=()):
        if "clear-text" in kinds and CT_WORD not in words:
            return {0}  # a clear-text count is only ever "readable in clear text"
        if kinds == {"code"} and any(w.lower() not in CODE_WORDS for w in words):
            return {0}  # affected in code is never exposed, exploited or running
        a = self.Lg.counts(S.CONFIRMED, kinds) if self.have else {0}
        if "clear-text" in kinds and self.have:
            a |= self.Lg.ct_parts
        for cls in named:
            a |= self.Lg.counts(cls, kinds)
        if self.have and "identity" in kinds and words and all(w.lower() == "exposed" for w in words):
            a |= self.Lg.then()  # exposed inside the window, stated and never counted as live (owner, 2026-12-11)
        return a

    def refuse(self, where, snippet, word, kinds, n, text):
        say = re.sub(r"\s+", " ", text.strip())[:160]
        if kinds == {"code"} and word.lower() not in CODE_WORDS:
            self.fail.append(f"{where}: counts {snippet.strip()!r} as '{word}': a lockfile shows a repository affected in "
                             f"code, never {word} (references/in-scope.md). Say affected: {say}")
            return
        T = self.Lg.T
        self.fail.append(f"{where}: counts {snippet.strip()!r} as '{word}', and the ledger has no "
                         f"{'/'.join(sorted(kinds))} count of {n} "
                         f"({'no ledger' if not self.have else 'CONFIRMED counts: ' + ', '.join(f'{k} {t[S.CONFIRMED]}' for k, t in T.items())}). "
                         f"Count only CONFIRMED items, or name the class: {say}")

    def labels(self, where, text, word):
        if not self.have:
            return
        toks = set(re.findall(r"[A-Za-z0-9][\w.:-]*[A-Za-z0-9]", text))
        hit = [(x, self.Lg.dead[x]) for x in toks if x in self.Lg.dead]
        hit += [(x, r) for x, r in self.Lg.spaced.items() if re.search(r"(?<!\w)" + re.escape(x) + r"(?!\w)", text)]
        for x, r in hit:
            self.fail.append(f"{where}: calls {x} '{word}', and it is {r['class']} ({'; '.join(r['why'])}): name its class")

    def row(self, where, text, header):
        """A table row, column by column: a class column holds that class's counts; a column whose header counts a
        noun as affected ("Affected hosts") holds CONFIRMED counts; a first cell that does ("Affected hosts" | 7)
        makes the row's other numbers its counts; each cell is also read as prose."""
        cs, hs = cells(text), header or []
        classes = {j: column_class(h) for j, h in enumerate(hs) if column_class(h)}
        titles = {j for j, c in enumerate(cs) if TITLE.match(c)}
        row_words = affect_words(" | ".join(c for j, c in enumerate(cs) if j not in titles))
        for j, c in enumerate(cs):
            h = hs[j] if j < len(hs) else ""
            nums = [num(x) for x in BARE.findall(clean(c))]
            if j in classes:
                for n in nums:
                    if n not in self.Lg.any_class(classes[j]):
                        self.fail.append(f"{where}: table row {text[:90]!r}: {n} under '{h}' is not a ledger count of {classes[j]}")
                continue
            hn = NOUN_IN.search(h)
            hw = affect_words(h)
            if CLEAR.search(h) and nums:
                named = [cls for cls, rx in CLASS_WORDS.items() if rx.search(h)]
                for n in nums:
                    if n not in self.allowed({"clear-text"}, named, [CT_WORD]):
                        self.refuse(where, f"{h}: {n}", CT_WORD, {"clear-text"}, n, text)
                continue
            if hn and hw and nums:
                kinds = kinds_of(hn.group(1))
                named = [cls for cls, rx in CLASS_WORDS.items() if rx.search(h)]
                for n in nums:
                    if n not in self.allowed(kinds, named, hw):
                        self.refuse(where, f"{h}: {n}", hw[0], kinds, n, text)
        first = cs[0] if cs else ""
        fn, fw = NOUN_IN.search(first), affect_words(first)
        ct = bool(CLEAR.search(first))
        if ct:
            fw = [CT_WORD]
        if not classes and (fn or ct) and fw and not BARE.findall(clean(first)) and 0 not in titles:
            kinds = {"clear-text"} if ct else kinds_of(fn.group(1))
            named = [cls for cls, rx in CLASS_WORDS.items() if rx.search(first)]
            for j, c in enumerate(cs[1:], 1):
                h = hs[j] if j < len(hs) else ""
                if NOUN_IN.search(h):
                    continue  # its own column's noun counts it
                if len(re.sub(r"\([^)]*\)", " ", clean(c)).split()) > VALUE_WORDS:
                    continue  # prose, read as prose below: its "91 days" is not the first cell's count
                for x in BARE.findall(clean(c)):
                    if num(x) not in self.allowed(kinds, named, fw):
                        self.refuse(where, f"{first}: {x}", fw[0], kinds, num(x), text)
        for c in cs:
            self.prose(where, c, header_words=[])
        if row_words and not classes and not any(rx.search(text) for rx in CLASS_WORDS.values()):
            self.labels(where, text, row_words[0])

    def prose(self, where, text, header_words=()):
        """A sentence, clause by clause. A clause's affected-words reach the next clause when it goes on about the
        same items ("— all of them affected"); a class named counts only in the clause that names it."""
        parts = [p for p in CLAUSE.split(text) if p.strip()]
        denominators = []
        for clause in parts:  # "Of 7 hosts": the noun a bare number elsewhere in the sentence counts
            c = clean(clause)
            for m in COUNT.finditer(c):
                if re.search(r"\bof\s+(?:the\s+|all\s+)?$", c[:m.start()], re.I):
                    denominators.append((kinds_of(m.group(2)), num(m.group(1))))
        for i, clause in enumerate(parts):
            if OUTSIDE.search(clause) or HYPO.search(clause):
                continue
            words = affect_words(clause) + list(header_words)
            ct = bool(CLEAR.search(clause))
            if ct:
                bad = [w for w in words if EXPOSE.fullmatch(w)]
                if bad:
                    self.fail.append(f"{where}: calls a credential readable in clear text '{bad[0]}': the word for it is "
                                     f"'readable in clear text', never exposed or compromised (references/clear-text.md): "
                                     + re.sub(r"\s+", " ", text.strip())[:160])
                words = [CT_WORD] + words
            if i + 1 < len(parts) and ANAPHOR.match(parts[i + 1]):
                words += affect_words(parts[i + 1])
            if not words:
                continue
            named = [cls for cls, rx in CLASS_WORDS.items() if rx.search(clause)]
            c = clean(clause)
            found = []
            for m in COUNT.finditer(c):
                pre = c[:m.start()]
                name = re.search(r"([A-Za-z][\w-]*)\s+$", pre)
                if m.group(1)[0].isdigit() and name and (
                        name.group(1).lower() in PRODUCT or
                        (name.group(1)[0].isupper() and name.group(1).lower() not in S_TOP and 1990 <= num(m.group(1)) <= 2039)):
                    continue  # a version, part of a name: Windows 11, Server 2016
                found.append((m.group(1), m.group(2), m.group(0), m.span(1),
                              bool(re.search(r"\bof\s+(?:the\s+|all\s+)?$", pre, re.I))))
            for m in COUNT_AFTER.finditer(c):
                found.append((m.group(2), m.group(1), m.group(0), m.span(2), False))
            if ct:
                seen = {sp for *_, sp, _ in found}
                found += [(m.group(1), m.group(2), m.group(0), m.span(1), False) for m in CT_NOUN.finditer(c)
                          if m.span(1) not in seen]
            spans = {sp for *_, sp, _ in found}
            bare = [(num(m.group(1)), m.span(1)) for m in BARE.finditer(c)]
            for n_txt, noun, snippet, span, denominator in found:
                if ct and kinds_of(noun) == {"code"}:
                    continue  # "the files in 15 repositories: 0 readable in clear text": where it looked, not a credential count
                n, kinds = num(n_txt), ({"clear-text"} if ct else kinds_of(noun))
                ok = self.allowed(kinds, named, words)
                if n in ok:
                    continue
                if denominator and self.have and n in self.Lg.totals(kinds):
                    if any(x != n and x in ok for x, sp in bare if sp not in spans):
                        continue  # "1 of 7 hosts", "Of the 7 hosts we read, 1 is affected"
                self.refuse(where, snippet, words[0], kinds, n, text)
            if not named and words:
                self.labels(where, clause, words[0])
        # "Of 30 hosts, 23 are confirmed, and 29 are affected": a bare number in an affected clause counts the
        # denominator's noun
        for kinds, d in denominators:
            for clause in parts:
                w = affect_words(clause)
                if not w or OUTSIDE.search(clause) or HYPO.search(clause):
                    continue
                named = [cls for cls, rx in CLASS_WORDS.items() if rx.search(clause)]
                c = clean(clause)
                if COUNT.search(c):
                    continue  # its counts carry their own noun, checked above
                for x in BARE.findall(c):
                    if num(x) != d and num(x) not in self.allowed(kinds, named, w):
                        self.refuse(where, x, w[0], kinds, num(x), text)

    def text(self, where, body):
        for s, h in units(body):
            if s.lstrip().startswith("|"):
                self.row(where, s, h)
            else:
                self.prose(where, s)


S_TOP = set("""the all only about over under nearly almost some another every exactly roughly approximately around just
at least most of in on by from to with for and but or so yet yes no we they there here these those our their its a an
total altogether still now today currently also then since after before until while when if where as both each more
fewer less than up across among between within without during including plus further other remaining rest already
which that what who whose this it i you overall""".split())


def main(project):
    fail = []
    der = os.path.join(project, "data", "derived")
    have = os.path.isfile(os.path.join(der, "scope.json"))
    rows, T = [], {}
    if have:
        L, rows, bad = S.run(project)
        if bad:
            fail += ["scope.json: " + b for b in bad]
            rows = []
        else:
            T = S.tally(L, rows)
            saved = load(os.path.join(der, "scope-classified.json"))
            if not saved or saved.get("items") != rows or saved.get("sets") != T:
                fail.append("data/derived/scope-classified.json is not what in_scope.py works out from scope.json now "
                            "(a hand edit, or the ledger changed since): run in_scope.py")
            md = os.path.join(project, "scope.md")
            if not os.path.isfile(md) or open(md, encoding="utf-8").read() != S.render(L, rows, T):
                fail.append("scope.md is not what in_scope.py writes from scope.json: run in_scope.py, never edit it")
    Lg = Ledger(rows, T)
    K = Checker(Lg, fail, have)
    by = {}
    for r in rows:
        by[r["id"]] = r
    for r in rows:
        by.setdefault(r["label"], r)
    noledger = "no data/derived/scope.json: counted items lack gate evidence (references/in-scope.md)"

    def twice(where, ids):
        """An item listed twice, by its id or its label."""
        seen = {}
        for x in ids:
            key = by[x]["id"] if x in by else x
            seen.setdefault(key, []).append(x)
        for key, xs in sorted(seen.items()):
            if len(xs) > 1:
                fail.append(f"{where}: {' and '.join(xs)} is listed twice" if len(set(xs)) == 1 else
                            f"{where}: {' and '.join(xs)} are the same item, listed twice")

    def own(where, r):
        """A clear-text item is its own finding: never in the threat's statements, answers or exposure counts."""
        if r["kind"] == "clear-text":
            fail.append(f"{where}: lists {r['label']}, a credential readable in clear text: it is reported as its own "
                        "finding (clear_text, on the clear-text question and in a precaution message), never in the "
                        "threat's statements, answers or exposure counts (references/clear-text.md)")
            return True
        return False

    def known(where, ids):
        if have:
            for x in ids:
                if x not in by:
                    fail.append(f"{where}: {x} is not in the ledger (scope.json)")
                else:
                    own(where, by[x])

    def exposed(where, ids):
        """Items stated as exposed then: each in the ledger with its exposed-then evidence. Never counted as live."""
        if not have:
            fail.append(f"{where}: {noledger}")
            return
        twice(where, ids)
        for x in ids:
            r = by.get(x)
            if r is None:
                fail.append(f"{where}: {x} is not in the ledger (scope.json)")
            elif own(where, r):
                pass
            elif not r.get("exposed_then"):
                fail.append(f"{where}: states {r['label']} as exposed then, and the ledger holds no exposed_then evidence for it")

    def need(where, ids):
        if not have:
            fail.append(f"{where}: {noledger}")
            return
        twice(where, ids)
        for x in ids:
            r = by.get(x)
            if r is None:
                fail.append(f"{where}: {x} is not in the ledger (scope.json)")
            elif own(where, r):
                pass
            elif r["class"] != S.CONFIRMED:
                fail.append(f"{where}: counts {r['label']}, which is {r['class']} ({'; '.join(r['why'])})")

    def clear(where, ids, counted):
        """Items listed as readable in clear text: each a clear-text item of the ledger, CONFIRMED when counted."""
        if not have:
            fail.append(f"{where}: {noledger}")
            return
        twice(where, ids)
        for x in ids:
            r = by.get(x)
            if r is None:
                fail.append(f"{where}: {x} is not in the ledger (scope.json)")
            elif r["kind"] != "clear-text":
                fail.append(f"{where}: lists {r['label']} as readable in clear text, and it is not a clear-text item")
            elif counted and r["class"] != S.CONFIRMED:
                fail.append(f"{where}: counts {r['label']} as readable in clear text, which is {r['class']} "
                            f"({'; '.join(r['why'])})")

    ct_rows = [r for r in rows if r["kind"] == "clear-text"]
    ct_conf = sorted(r["label"] for r in ct_rows if r["class"] == S.CONFIRMED)

    def items(obj):
        """Every item an answer, a message or a statement lists: assets (and the older hosts), identities, indicators."""
        return [x for k in ("assets", "hosts", "identities", "indicators") for x in (obj.get(k) or [])]

    # VEX: an affected statement counts every asset and identity it lists; its text is read like a document's
    for v in load(os.path.join(der, "vex.json"), []) or []:
        ids = items(v)
        where = f"VEX {v.get('id')}"
        if v.get("status") == "affected":
            if not ids:
                fail.append(f"{where}: affected, and names no asset from the ledger (assets)")
            else:
                need(f"{where} (affected)", ids)
        else:
            twice(where, ids)
            known(where, ids)
        for f in ("action_statement", "impact_statement", "status_notes", "evidence"):
            if isinstance(v.get(f), str):
                K.text(f"{where} {f}", v[f])

    # Headline: a figure that counts assets, indicators or identities is a ledger count
    for h in load(os.path.join(der, "headline.json"), []) or []:
        c = h.get("counts")
        label = str(h.get("label", ""))
        if c:
            s, cls = c.get("set"), c.get("class", S.CONFIRMED)
            if not have:
                fail.append(f"headline '{label}': {noledger}")
            elif s not in T or cls not in S.ORDER:
                fail.append(f"headline '{label}': counts set {s} / class {cls}, which the ledger does not have")
            else:
                if str(h.get("value", "")).replace(",", "") != str(T[s][cls]):
                    fail.append(f"headline '{label}': value {h.get('value')} is not the ledger's {cls} count of {s} ({T[s][cls]})")
                if cls != S.CONFIRMED and not CLASS_WORDS[cls].search(label):
                    fail.append(f"headline '{label}': counts {cls} items, and its label must say so")
                if ("clear-text" in Lg.kinds.get(s, ())) != bool(CLEAR.search(label)) or (CLEAR.search(label) and EXPOSE.search(label)):
                    fail.append(f"headline '{label}': a count of the clear-text set says readable in clear text, never "
                                "exposed or compromised, and only that set's count says it (references/clear-text.md)")
        elif NOUN_IN.search(label) and affects(label):
            fail.append(f"headline '{label}': counts assets or indicators; give it counts from the ledger (set, class)")

    # Incident-response answers: every item a YES lists is CONFIRMED; a gated YES lists at least one
    G = gates(project)
    for f in sorted(glob.glob(os.path.join(der, "ir", "*.json"))):
        a = load(f, {}) or {}
        qid = a.get("id") or os.path.basename(f)[:-5]
        g, yes, ids = G.get(qid), a.get("answer") == "YES", items(a)
        ct = list(a.get("clear_text") or [])
        if g == "clear-text":
            if ids or a.get("exposed_then"):
                fail.append(f"IR {qid}: the clear-text question lists its places under clear_text only, never as the "
                            "threat's assets, identities, indicators or exposure")
            if yes and not ct:
                fail.append(f"IR {qid}: YES states a credential readable in clear text and lists none from the ledger (clear_text)")
            if have and ct_conf and not yes:
                fail.append(f"IR {qid}: the ledger has {len(ct_conf)} credentials readable in clear text (CONFIRMED): the "
                            "answer is YES, and lists them")
            elif yes and have and sorted(set(by[x]["label"] for x in ct if x in by)) != ct_conf:
                fail.append(f"IR {qid}: YES lists {len(set(ct))} of the ledger's {len(ct_conf)} credentials readable in "
                            "clear text (CONFIRMED): list each one")
            if ct:
                clear(f"IR {qid}" + (" (YES)" if yes else ""), ct, yes)
            continue
        if ct:
            fail.append(f"IR {qid}: lists clear_text, which only the clear-text question does: a credential readable in "
                        "clear text is its own finding, never the threat's (references/clear-text.md)")
        if a.get("exposed_then"):
            exposed(f"IR {qid}", list(a["exposed_then"]))
        if yes and g == "exposed" and not a.get("exposed_then"):
            fail.append(f"IR {qid}: YES states exposure and lists nothing from the ledger (exposed_then)")
        elif yes and g in ("asset", "indicator"):
            key = "assets" if g == "asset" else "indicators"
            got = (a.get("indicators") or []) if g == "indicator" else \
                (a.get("assets") or []) + (a.get("hosts") or []) + (a.get("identities") or [])
            if not got:
                fail.append(f"IR {qid}: YES counts {g}s and lists none from the ledger ({key})")
        if yes and ids:
            need(f"IR {qid} (YES)", ids)
        elif ids:
            twice(f"IR {qid}", ids)
            known(f"IR {qid}", ids)

    if have and "clear-text" in T and os.path.isfile(os.path.join(der, "ir-head.json")):
        q = [k for k, v in G.items() if v == "clear-text"]
        if not q:
            fail.append("ir-head.json: this run classified its reads for clear-text credentials: add the clear-text "
                        "question to extra, with gate clear-text, and answer it (references/clear-text.md)")
        elif not any(os.path.isfile(os.path.join(der, "ir", f"{k}.json")) for k in q):
            fail.append(f"IR {q[0]}: the clear-text question has no answer (data/derived/ir/{q[0]}.json)")

    # Messages: a clear-text place goes in a precaution message, by its label under clear_text
    in_msgs = set()
    for f in sorted(glob.glob(os.path.join(der, "dm", "*.json"))):
        m = load(f, {}) or {}
        mid = m.get("id") or os.path.basename(f)[:-5]
        ids = items(m)
        if ids:
            need(f"message {mid}", ids)
        if m.get("exposed_then"):
            exposed(f"message {mid}", list(m["exposed_then"]))
        ct = list(m.get("clear_text") or [])
        if ct:
            clear(f"message {mid}", ct, True)
            if m.get("kind") != "precaution":
                fail.append(f"message {mid}: lists clear_text, and is a {m.get('kind')}: a credential readable in clear "
                            "text goes in a precaution message, one per area of ownership")
            in_msgs |= {by[x]["label"] for x in ct if x in by}
    if have and ct_conf and os.path.isfile(os.path.join(der, "dm-head.json")):
        miss = [x for x in ct_conf if x not in in_msgs]
        if miss:
            fail.append(f"messages: no precaution message lists {', '.join(miss)} under clear_text: each credential readable "
                        "in clear text reaches the team that owns it (references/dm.md)")

    # The published documents
    for doc in DOCS:
        p = os.path.join(project, f"{doc}.md")
        if os.path.isfile(p):
            K.text(f"{doc}.md", open(p, encoding="utf-8").read())
    if fail:
        print("check_scope: FAILED (references/in-scope.md)\n  " + "\n  ".join(fail))
        return 1
    if have:
        n = sum(1 for r in rows if r["class"] == S.CONFIRMED)
        print(f"scope check passed: {len(rows)} items in the ledger, {n} CONFIRMED; every count holds to it")
    else:
        print("scope check passed: no ledger, and nothing counts an asset, indicator or identity")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
