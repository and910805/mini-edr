"""Draws docs/results-{zh,en}-{light,dark}.svg from docs/attack-tests.json: one row for each product, one column for each measure.

Usage: python3 docs/results.py
"""
import json
import pathlib
from xml.sax.saxutils import escape

OUT = pathlib.Path(__file__).resolve().parent
DATA = json.loads((OUT / "attack-tests.json").read_text("utf-8"))
SANS = "-apple-system,BlinkMacSystemFont,'Segoe UI','Noto Sans TC','PingFang TC','Microsoft JhengHei',sans-serif"
PRODUCTS = ["mini-edr", "Falco, all rules", "Falco, default rules", "Tracee"]
N = DATA["tests"]

TEXT = {
    "zh": {
        "names": ["mini-edr", "Falco，全部規則", "Falco，預設規則", "Tracee"],
        "columns": [("偵測到的攻擊", f"{N['held_out']} 項未看過的 Atomic 測試", "越高越好"), ("誤報", f"{N['normal_unseen']} 個未看過的正常程式", "越低越好"),
                    ("CPU 時間", "相同負載下的秒數", "越低越好"), ("記憶體", "MiB", "越低越好")],
        "title": "mini-edr、Falco 與 Tracee 的比較",
    },
    "en": {
        "names": ["mini-edr", "Falco, all rules", "Falco, default rules", "Tracee"],
        "columns": [("Attacks detected", f"{N['held_out']} held-out Atomic tests", "higher is better"), ("False positives", f"{N['normal_unseen']} unseen normal programs", "lower is better"),
                    ("CPU time", "seconds, same load", "lower is better"), ("Memory", "MiB", "lower is better")],
        "title": "mini-edr, Falco and Tracee compared",
    },
}
THEME = {"light": dict(bg="#ffffff", ink="#1f2328", soft="#59636e", line="#d1d9e0", accent="#2c5fdb", other="#afb8c1"),
         "dark": dict(bg="#0d1117", ink="#e6edf3", soft="#9198a1", line="#343b44", accent="#739cf8", other="#656c76")}

LEFT, COLUMN, BAR, ROW, TOP, WIDTH = 168, 188, 112, 38, 96, 920


def values():
    share = DATA["medium_or_high"]
    bench = lambda p, what: DATA["bench"]["mini-edr -alerts-only" if p == "mini-edr" else p][what]
    yield [(share[p]["held_out"] / N["held_out"], f"{share[p]['held_out'] / N['held_out']:.0%}") for p in PRODUCTS], 1
    yield [(share[p]["normal_unseen"] / N["normal_unseen"], f"{share[p]['normal_unseen'] / N['normal_unseen']:.0%}") for p in PRODUCTS], 1
    for what, form in (("cpu_s", "{:.2f}"), ("mib", "{:.0f}")):
        column = [(bench(p, what), form.format(bench(p, what))) for p in PRODUCTS]
        yield column, max(v for v, _ in column)


def draw(lang, mode):
    t, c = TEXT[lang], THEME[mode]
    height = TOP + ROW * len(PRODUCTS) + 16
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height}" width="{WIDTH}" height="{height}" font-family="{SANS}" role="img">',
           f"<title>{escape(t['title'])}</title>", f'<rect width="{WIDTH}" height="{height}" rx="8" fill="{c["bg"]}"/>']
    text = lambda x, y, s, size=13, fill="ink", weight=400, anchor="start": out.append(
        f'<text x="{x}" y="{y}" font-size="{size}" fill="{c[fill]}" font-weight="{weight}" text-anchor="{anchor}">{escape(s)}</text>')
    for i, name in enumerate(t["names"]):
        text(LEFT - 16, TOP + ROW * i + 23, name, 13.5, "ink", 700 if i == 0 else 400, "end")
    for k, ((title, what, better), (column, top)) in enumerate(zip(t["columns"], values())):
        x = LEFT + COLUMN * k
        text(x, 32, title, 15, "ink", 700)
        text(x, 52, what, 11.5, "soft")
        text(x, 69, better, 11.5, "soft")
        for i, (v, label) in enumerate(column):
            y, w = TOP + ROW * i + 9, max(BAR * v / top, 3)
            r = min(4, w / 2)
            out.append(f'<path d="M{x} {y}h{w - r:.1f}a{r:.1f} {r:.1f} 0 0 1 {r:.1f} {r:.1f}v{20 - 2 * r:.1f}a{r:.1f} {r:.1f} 0 0 1 -{r:.1f} {r:.1f}h-{w - r:.1f}z" fill="{c["accent" if i == 0 else "other"]}"/>')
            text(round(x + w + 8, 1), y + 15, label, 13, "ink", 700 if i == 0 else 400)
        out.append(f'<path d="M{x - .5} {TOP + 2}v{ROW * len(PRODUCTS) - 4}" stroke="{c["line"]}"/>')
    return "\n".join([*out, "</svg>\n"])


for lang in TEXT:
    for mode in THEME:
        (OUT / f"results-{lang}-{mode}.svg").write_text(draw(lang, mode), "utf-8", newline="\n")
