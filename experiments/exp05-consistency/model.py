"""EXP-05 (research only): exhaustive small-model checks. Run: uv run --no-project python model.py
Part 1  explores every interleaving of a tiny authorization system and reports whether a stale Allow is reachable.
Part 2  enumerates every policy outcome multiset up to size 4 and checks the combining rule."""
from collections import deque
from itertools import product, combinations_with_replacement, permutations

# ---------- Part 1 ----------
# Timeline of authoritative writes: rev 0: bob may read folder. rev 1: bob removed. rev 2: secret file added.
# Violation: a check issued after the revoke was acknowledged still says Allow. For the secret file this is the "new enemy" case.
# "caller's token": the caller passes the newest revision it knows, here the acknowledged one.
MAXT, TTL, MAX_AGE = 8, 2, 3
def explore(design):
    """state = (time, primary rev, evaluator rev, last sync time, time bob's Allow was cached, revoke time, link up)"""
    start = (0, 0, 0, 0, 0, None, True)
    seen, todo, worst = {start}, deque([start]), None
    while todo:
        t, p, e, sync, cached, revoked, up = todo.popleft()
        if p >= 1:                                      # a check for bob, after the revoke was acknowledged
            live = p < 1 if up else False               # ask the primary; refuse when it cannot be reached
            allow = {"ttl cache over primary": t - cached < TTL or live,
                     "local copy, push only": e < 1,
                     "local copy, max age": e < 1 and t - sync <= MAX_AGE,
                     "local copy, caller's token": e < 1 if e >= p else live,
                     "read primary": live}[design]
            if allow: worst = max(worst or 0, t - revoked)
        nxt = []
        # a tick; while the link is up and the copy is current, a heartbeat refreshes the sync time
        if t < MAXT: nxt.append((t + 1, p, e, t + 1 if up and e == p else sync, cached, revoked, up))
        if p < 1: nxt.append((t, p, e, sync, t, revoked, up))          # bob is checked again and re-cached
        if p < 2: nxt.append((t, p + 1, e, sync, cached, t if p == 0 else revoked, up))
        if up and e < p: nxt.append((t, p, p, t, cached, revoked, up)) # delivery may be arbitrarily late
        nxt.append((t, p, e, sync, cached, revoked, not up))
        for n in nxt:
            if n not in seen: seen.add(n); todo.append(n)
    return worst, len(seen)
DESIGNS = ("ttl cache over primary", "local copy, push only", "local copy, max age", "local copy, caller's token", "read primary")
print(f"Part 1: every interleaving, horizon {MAXT} ticks, TTL {TTL}, max age {MAX_AGE}, link may drop at any time")
for d in DESIGNS:
    w, n = explore(d)
    print(f"  {d:27} states {n:5}  " + ("no stale Allow reachable" if w is None else f"STALE ALLOW up to {w} ticks after the revoke" + (" (= horizon, unbounded)" if w >= MAXT else "")))

def restore(epoch):
    """Backup at rev 1 (bob allowed), revoke makes rev 2, restore to rev 1, unrelated write makes a different rev 2."""
    evaluator = (0, 2, "deny")                         # synced before the restore
    primary = (1 if epoch else 0, 2, "allow")          # restored history, bob allowed again at the same number
    same = evaluator[:2] == primary[:2]
    return "evaluator believes it is current but holds different data" if same else "mismatch detected, evaluator reloads"
print("  restore from backup, counter only     :", restore(False))
print("  restore from backup, epoch + counter  :", restore(True))

# ---------- Part 2 ----------
OUT = [(k, r) for k in ("permit", "forbid") for r in ("true", "false", "error")]
def cedar(ps):
    if ("forbid", "true") in ps: return "deny"
    return "allow" if ("permit", "true") in ps else "deny"
def strict(ps):
    if ("forbid", "true") in ps: return "deny"
    if ("forbid", "error") in ps: return "indeterminate"
    return "allow" if ("permit", "true") in ps else "deny"
def props(f):
    sets = [s for n in range(5) for s in combinations_with_replacement(OUT, n)]
    order = sum(len({f(q) for q in permutations(s)}) > 1 for s in sets)
    grant = sum(f(s) != "allow" and f(s + (("forbid", r),)) == "allow" for s in sets for r in ("true", "false", "error"))
    swallowed = sum(f(s) == "allow" and ("forbid", "error") in s for s in sets)
    empty = f(())
    noflip = sum(f(s[:i] + ((s[i][0], "error"),) + s[i+1:]) == "allow" != f(s) for s in sets for i in range(len(s)))
    return dict(sets=len(sets), order_dependent=order, adding_forbid_grants=grant, allow_despite_errored_forbid=swallowed, error_turns_refusal_into_allow=noflip, no_policies=empty)
print("Part 2: combining rule over all policy outcomes up to 4 policies")
print("  plain Cedar rule :", props(cedar)); print("  strict combiner  :", props(strict))
assert [explore(d)[0] for d in DESIGNS] == [TTL - 1, MAXT, MAX_AGE, None, None]
assert all(props(strict)[k] == 0 for k in ("order_dependent", "adding_forbid_grants", "allow_despite_errored_forbid", "error_turns_refusal_into_allow"))
