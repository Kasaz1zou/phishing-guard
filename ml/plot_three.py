"""ポスター用：3つの検知方法の比較グラフ（95%信頼区間つき）を描く。"""
import json
from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parent.parent
d = json.loads((ROOT / "results" / "three.json").read_text(encoding="utf-8"))
plt.rcParams["font.family"] = "Liberation Serif"
methods = [("自作AIだけ", "Lightweight AI only", "#9aa5b1"),
           ("Geminiだけ", "Gemini only", "#e08a2c"),
           ("二段構え", "Two-stage", "#1c3a6b")]
metrics = [("accuracy", "Accuracy"), ("phish_detected", "Phishing\ndetected"),
           ("legit_correct", "Legitimate sites\njudged correctly")]
fig, ax = plt.subplots(figsize=(7.75, 4.6), dpi=250)
w = 0.26
for i, (key, label, color) in enumerate(methods):
    r = d["methods"][key]["全体"]
    xs = [j + (i - 1) * w for j in range(len(metrics))]
    vals = [r[m] for m, _ in metrics]
    lo = [v - r["ci95"][m][0] for v, (m, _) in zip(vals, metrics)]
    hi = [r["ci95"][m][1] - v for v, (m, _) in zip(vals, metrics)]
    ax.bar(xs, vals, w * 0.92, color=color, label=label, zorder=2)
    ax.errorbar(xs, vals, yerr=[lo, hi], fmt="none", ecolor="black", capsize=4, lw=1.2, zorder=3)
    for x, v, h in zip(xs, vals, hi):
        ax.text(x, v + h + 0.2, f"{v:.1f}", ha="center", va="bottom", fontsize=17)
ax.set_xticks(range(len(metrics)), [m[1] for m in metrics], fontsize=21)
ax.set_ylim(85, 101.8)
ax.set_ylabel("%", fontsize=20)
ax.tick_params(axis="y", labelsize=18)
ax.grid(axis="y", color="#dddddd", zorder=0)
for s in ("top", "right"):
    ax.spines[s].set_visible(False)
ax.legend(loc="upper center", bbox_to_anchor=(0.5, 1.16), ncol=3, frameon=False, fontsize=20, handlelength=1.2, columnspacing=1.2)
fig.tight_layout()
out = ROOT / "docs" / "images" / "three.png"
fig.savefig(out)
print(out)
