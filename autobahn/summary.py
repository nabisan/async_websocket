import json
import sys
from collections import Counter

index = json.load(open(sys.argv[1]))
fine = {"OK", "NON-STRICT", "INFORMATIONAL"}
failed = False
for agent, cases in index.items():
    seen = Counter()
    notes = []
    deflate = 0
    for case, r in cases.items():
        b, c = r["behavior"], r["behaviorClose"]
        if case.split(".")[0] in ("12", "13") and b == "UNIMPLEMENTED":
            deflate += 1
            continue
        seen[b] += 1
        if b != "OK" or c != "OK":
            notes.append(f"{case} {b}/{c}")
        failed |= b not in fine or c not in fine
    print(f"{agent}: {sum(seen.values())} cases in 1-11:", ", ".join(f"{k} {n}" for k, n in sorted(seen.items())))
    print(f"  12-13 permessage-deflate UNIMPLEMENTED: {deflate}")
    print("  not OK:", " ".join(sorted(notes, key=lambda s: [int(p) for p in s.split()[0].split(".")])))
sys.exit(1 if failed else 0)
