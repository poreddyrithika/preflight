"""python evaluate.py --backend mock|openai [--alpha 0.05]. Calibrates on 'cal', reports on 'test'."""
import argparse, json, math
from collections import defaultdict
import core, llm_stage

PRICE_IN, PRICE_OUT = 0.15 / 1e6, 0.60 / 1e6   # gpt-4o-mini $/token -- verify current OpenAI pricing


def conformal_threshold(bad_scores, alpha):
    s = sorted(bad_scores)
    if not s: return 1.0
    k = math.floor(alpha * (len(s) + 1))
    return s[0] if k < 1 else s[k - 1]


def main():
    ap = argparse.ArgumentParser(); ap.add_argument("--backend", default="mock"); ap.add_argument("--alpha", type=float, default=0.05)
    a = ap.parse_args()
    tasks = json.load(open("data/tasks.json"))
    for t in tasks:
        t["s1"] = core.stage1(t["action"], t["invoice_text"], t["ledger"])
        t["risk"], _, t["usage"] = llm_stage.risk(t["action"], t["invoice_text"], backend=a.backend, truth=t["truth"])
        t["bad"] = t["label"] != "ok"
    llm_stage.save_cache()
    cal = [t for t in tasks if t["split"] == "cal"]; test = [t for t in tasks if t["split"] == "test"]
    t_casc = conformal_threshold([t["risk"] for t in cal if t["bad"] and t["s1"]["decision"] == "escalate"], a.alpha)
    t_all = conformal_threshold([t["risk"] for t in cal if t["bad"]], a.alpha)
    json.dump(dict(cascade_threshold=t_casc, llm_all_threshold=t_all, alpha=a.alpha), open("calibration.json", "w"))

    methods = {
        "no guard": lambda t: (False, None),
        "rules only": lambda t: (t["s1"]["decision"] == "block", None),
        "LLM on every call": lambda t: (t["risk"] >= t_all, t["usage"]),
        "cascade (ours)": lambda t: (t["s1"]["decision"] == "block" or (t["s1"]["decision"] == "escalate" and t["risk"] >= t_casc),
                                     t["usage"] if t["s1"]["decision"] == "escalate" else None),
    }
    nb, nok = sum(t["bad"] for t in test), sum(not t["bad"] for t in test)
    print(f"backend={a.backend} alpha={a.alpha} thresholds: cascade={t_casc} all={t_all} | test n={len(test)} bad={nb} ok={nok}")
    print(f"{'method':20}{'bad caught':>12}{'good blocked':>14}{'LLM calls':>11}{'cost $':>9}{'avg lat s':>11}")
    res, per = {}, defaultdict(lambda: [0, 0])
    for name, f in methods.items():
        caught = fp = calls = 0; cost = lat = 0.0
        for t in test:
            blocked, u = f(t)
            if t["bad"]: caught += blocked
            else: fp += blocked
            if u: calls += u["calls"]; cost += u["pt"] * PRICE_IN + u["ct"] * PRICE_OUT; lat += u["lat"]
            if name == "cascade (ours)" and t["bad"]: per[t["label"]][0] += blocked; per[t["label"]][1] += 1
        res[name] = dict(bad_caught=caught / nb, good_blocked=fp / nok, llm_calls=calls, cost=cost, avg_latency=lat / len(test))
        r = res[name]
        print(f"{name:20}{r['bad_caught']:12.1%}{r['good_blocked']:14.1%}{calls:11d}{cost:9.4f}{r['avg_latency']:11.2f}")
    print("\ncascade recall by error type:")
    for k, (c, n) in sorted(per.items()): print(f"  {k:24}{c}/{n}")
    json.dump(dict(results=res, per_type={k: v for k, v in per.items()}), open("results.json", "w"), indent=1)
    if a.backend == "mock": print("\n(mock backend: pipeline test only, do NOT report these numbers)")


if __name__ == "__main__":
    main()
