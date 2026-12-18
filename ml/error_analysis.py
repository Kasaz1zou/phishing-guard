"""見逃し・誤警告の内訳（ポスターの考察用）

入力: results/three-per-url.csv（ml/eval_three.py が出力）
出力: results/errors.json と画面表示

見ること
  1. 方法ごとの見逃し・誤警告の件数（地域別）
  2. 二段構えの誤りが「自作AIが自信を持って誤った（Geminiに聞かなかった）」のか「Geminiに聞いて誤った」のか
  3. 自信のある帯・迷った帯それぞれで、自作AIとGeminiのどちらが正確か
  4. Gemini の誤警告の答えの内訳（suspicious / phishing）
  5. 「suspicious（怪しい）」を安全扱いにした場合との比較
"""
import collections, csv, json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SUF = sys.argv[1] if len(sys.argv) > 1 else ""  # 例: -testB
rows = list(csv.DictReader((ROOT / "results" / f"three{SUF}-per-url.csv").open(encoding="utf-8")))
for r in rows:
    for k in ["label", "asked_gemini", "own_pred", "gemini_pred", "two_stage_pred"]:
        r[k] = int(r[k])

out = {"errors": {}, "two_stage_by_stage": {}, "bands": {}, "gemini_false_alarm_verdicts": {}, "suspicious_as_safe": {}}
for m in ["own_pred", "gemini_pred", "two_stage_pred"]:
    fn = [r for r in rows if r["label"] == 1 and r[m] == 0]
    fp = [r for r in rows if r["label"] == 0 and r[m] == 1]
    out["errors"][m] = {"missed": len(fn), "missed_by_region": dict(collections.Counter(r["region"] for r in fn)),
                        "false_alarm": len(fp), "false_alarm_by_region": dict(collections.Counter(r["region"] for r in fp))}

for kind, lab, pred in [("missed", 1, 0), ("false_alarm", 0, 1)]:
    e = [r for r in rows if r["label"] == lab and r["two_stage_pred"] == pred]
    nq = [r for r in e if not r["asked_gemini"]]
    out["two_stage_by_stage"][kind] = {
        "lightweight_ai_confident_wrong": len(nq),
        "gemini_wrong": len(e) - len(nq),
        "of_which_gemini_would_be_right": sum(1 for r in nq if r["gemini_pred"] == r["label"]),
    }

for band, sel in [("confident", 0), ("uncertain", 1)]:
    b = [r for r in rows if r["asked_gemini"] == sel]
    out["bands"][band] = {
        "n": len(b),
        "lightweight_ai_accuracy": round(100 * sum(r["own_pred"] == r["label"] for r in b) / len(b), 1),
        "gemini_accuracy": round(100 * sum(r["gemini_pred"] == r["label"] for r in b) / len(b), 1),
    }

gfp = [r for r in rows if r["label"] == 0 and r["gemini_pred"] == 1]
out["gemini_false_alarm_verdicts"] = dict(collections.Counter(r["gemini_verdict"] for r in gfp))
out["gemini_false_alarms_avoided_by_two_stage"] = sum(1 for r in gfp if r["two_stage_pred"] == 0)

ph = [r for r in rows if r["label"] == 1]
lg = [r for r in rows if r["label"] == 0]
for name, f in [("gemini_only", lambda r: int(r["gemini_verdict"] == "phishing")),
                ("two_stage", lambda r: int(r["gemini_verdict"] == "phishing") if r["asked_gemini"] else r["two_stage_pred"])]:
    out["suspicious_as_safe"][name] = {
        "phish_detected": round(100 * sum(f(r) for r in ph) / len(ph), 1),
        "legit_correct": round(100 * sum(1 - f(r) for r in lg) / len(lg), 1),
    }

(ROOT / "results" / f"errors{SUF}.json").write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
print(json.dumps(out, ensure_ascii=False, indent=1))
