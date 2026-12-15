import json,sys
d=json.load(open(sys.argv[1]))
h=lambda s: s if s else "-"
for g in d["testGroups"]:
    for t in g["tests"]:
        assert t["result"] in ("valid","invalid"), t["result"]
        print(t["tcId"], h(g["publicKey"]), h(t.get("ctx","")), h(t["msg"]), h(t["sig"]), 1 if t["result"]=="valid" else 0)
