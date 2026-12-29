"""Deterministic corpus + naive reference evaluator. Usage: python gen_corpus.py corpus.json"""
import json, random, sys
R = random.Random(20261229)
groups = ["approvers"] + [f"g{i}" for i in range(40)]
gparent = {g: [] for g in groups}
for i in range(40):                                   # acyclic: only point at lower index
    for _ in range(R.choice([0, 1, 1, 2])):
        gparent[f"g{i}"].append("approvers" if i < 6 else f"g{R.randrange(i)}")
def closure(gs):
    seen, todo = set(), list(gs)
    while todo:
        g = todo.pop()
        if g not in seen:
            seen.add(g); todo += gparent[g]
    return sorted(seen)
users = [dict(id=f"u{i}", tenant=R.choice("AB"), department=R.choice(["fin", "ops"]),
              direct=R.sample(groups, R.choice([1, 2, 3]))) for i in range(120)]
docs = [dict(id=f"d{i}", tenant=R.choice("AB"), department=R.choice(["fin", "ops"]),
             state=R.choice(["submitted"] * 4 + ["draft"]), amount=R.choice([500, 10000, 10001, 90000]),
             legalHold=R.random() < .12, submitter=R.choice(users)["id"], viewers=R.choice(groups[:12]))
        for i in range(400)]
def ref(u, d, c):
    gs = closure(u["direct"])
    deny = d["legalHold"] or u["id"] == d["submitter"] or not c["deviceTrusted"]
    permit = ("approvers" in gs and d["viewers"] in gs and u["tenant"] == d["tenant"]
              and u["department"] == d["department"] and d["state"] == "submitted" and c["aal"] >= 2
              and (d["amount"] <= 10000 or c["approvals"] >= 1))
    return permit and not deny
cases = []
while len(cases) < 5000:
    d = R.choice(docs); u = R.choice(users)
    # bias toward near misses, otherwise nearly everything is a default deny
    if R.random() < .8:
        pool = [x for x in users if x["tenant"] == d["tenant"] and x["department"] == d["department"]
                and d["viewers"] in closure(x["direct"])] or users
        u = R.choice(pool)
    if R.random() < .1: u = next(x for x in users if x["id"] == d["submitter"])
    c = dict(aal=R.choice([1, 2, 2, 3]), approvals=R.choice([0, 1, 2]), deviceTrusted=R.random() < .85)
    cases.append(dict(principal=dict(id=u["id"], tenant=u["tenant"], department=u["department"],
                 direct=u["direct"], groups=closure(u["direct"])), resource=d, context=c, expect=ref(u, d, c)))
json.dump(dict(groupParents=gparent, cases=cases), open(sys.argv[1], "w"), indent=None)
print(len(cases), "cases,", sum(c["expect"] for c in cases), "allow")
