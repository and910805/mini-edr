"""Draws docs/architecture-{zh,en}-{light,dark}.svg.

One line in the picture is one event. Lines start at the watched containers, most of
them stop at the filter in the kernel, the rest is sorted, queued, analysed, and one
of them becomes the alert at the bottom. The orange line is the example.

Usage: python3 docs/architecture.py
"""
import pathlib
import re
from xml.sax.saxutils import escape

OUT = pathlib.Path(__file__).resolve().parent
RULES = int(re.search(r"ownRules = (\d+)", (OUT.parent / "attack.go").read_text("utf-8"))[1])
SIGMA = 131

SANS = "-apple-system,BlinkMacSystemFont,'Segoe UI','Noto Sans TC','PingFang TC','Microsoft JhengHei',sans-serif"
MONO = "ui-monospace,SFMono-Regular,Menlo,Consolas,monospace"

# ---------------------------------------------------------------- words

TEXT = {
    "zh": {
        "title": "mini-edr 架構：容器的系統呼叫進入 Linux 核心，eBPF 程式只放行需要的事件，經過環形緩衝區，由 mini-edr 還原程序樹、比對規則、去除重複，最後輸出一行 JSON 告警",
        "apps": ("容器", "應用程式不需修改"),
        "kernel": ("Linux 核心", "mini-edr 的 eBPF 程式在核心內篩選，只放行需要的事件"),
        "edr": ("mini-edr", "與應用程式並排執行的一個容器", "Go，單一執行檔"),
        "boxes": ("網站與 API", "資料庫", "工作程序"),
        "calls": "系統呼叫",
        "filter": "eBPF 篩選",
        "core": ("C，CO-RE", "同一個目的檔", "適用不同核心"),
        "process": ("程序", "啟動、建立、結束"),
        "file": ("檔案", "寫入、改名、硬連結", "讀取憑證檔"),
        "net": ("網路", "對外連線"),
        "buffer": ("環形緩衝區", "16 MiB", "上方四分之一", "保留給程序事件，", "檔案事件再多", "也蓋不掉程式啟動"),
        "limits": ("最小權限", "檔案系統唯讀，無網路", "只有 BPF 與 PERFMON", "只偵測，不阻擋"),
        "tree": ("程序樹", "誰啟動了誰、在哪個容器、", "屬於哪個服務"),
        "rules": ("規則引擎", f"{RULES} 條行為規則、{SIGMA} 條 Sigma", "IP 情資（選用）"),
        "quiet": ("去重與例外", "移除重複告警與已知誤報"),
        "alert": "`node` 經由 shell 執行了探查命令 `id`",
        "output": "標準輸出，每行一筆 JSON，可接任何日誌系統",
    },
    "en": {
        "title": "mini-edr architecture: system calls of the containers enter the Linux kernel, eBPF programs let only the needed events pass, a ring buffer carries them to mini-edr, which rebuilds the process tree, applies the rules, removes repetitions and writes one line of JSON per alert",
        "apps": ("Containers", "apps unchanged"),
        "kernel": ("Linux kernel", "mini-edr's eBPF programs let only the needed events pass"),
        "edr": ("mini-edr", "one container beside the others", "Go, one binary"),
        "boxes": ("Web, API", "Database", "Worker"),
        "calls": "system calls",
        "filter": "eBPF filter",
        "core": ("C, CO-RE", "one object file for", "different kernels"),
        "process": ("Process", "start, fork, exit"),
        "file": ("File", "write, rename, link", "credential files read"),
        "net": ("Network", "outgoing connection"),
        "buffer": ("Ring buffer", "16 MiB", "top quarter kept", "for process events,", "so a flood of files", "cannot hide them"),
        "limits": ("Least privilege", "read-only, no network", "only BPF and PERFMON", "detects, does not block"),
        "tree": ("Process tree", "who started what, in which", "container, for which service"),
        "rules": ("Rule engine", f"{RULES} behaviour rules, {SIGMA} Sigma", "IP lists (optional)"),
        "quiet": ("Repeats, exceptions", "repeats, known false positives"),
        "alert": "`node` ran the discovery command `id` through a shell",
        "output": "standard output, one JSON record per line, for any log system",
    },
}

STEPS = {"tree": "node > sh > id", "rules": "EDR-003 high T1033"}
JSON = [("type", '"alert"'), ("rule", '"EDR-003"'), ("severity", '"high"'),
        ("attack", '["T1033"]'), ("chain", '"node > sh > id"')]

THEME = {
    "light": dict(bg="#ffffff", ink="#1f2328", soft="#59636e", edge="#d1d9e0", tint="#f4f6f9",
                  call="#c2cad2", main="#2c5fdb", lane="#dfe8fd", hot="#c83c0a", glow="#fdf2ed"),
    "dark": dict(bg="#0d1117", ink="#e6edf3", soft="#9198a1", edge="#343b44", tint="#151b23",
                 call="#444c56", main="#739cf8", lane="#1d2b4d", hot="#ff8e5c", glow="#1f1815"),
}

# ---------------------------------------------------------------- grid (unit 8)

W, H = 960, 552
M = 8
TOP, BOTTOM = 64, 424
APP = (M, 104)            # x from, to
KERNEL = (136, 608)
EDR = (640, W - M)
STRIP = (464, 544)        # y from, to
BOX_H, BOX_GAP = 112, 12  # three containers fill TOP..BOTTOM
PITCH = 8                 # between system calls
FILTER = 224              # x of the filter
GROUP = 304               # x where the sorted groups and their labels start
STEP = 5                  # between events
BUFFER = (488, 84, 104, 88)
TURN = (636, 176)         # centre of the turn into mini-edr
STATIONS = (196, 284, 372)
LABEL = 744               # x of the labels in mini-edr

# events that pass the filter: container, line in it, kind
PASS = {
    "process": [(0, 3), (0, 6), (1, 2)],
    "file": [(0, 10), (1, 5), (1, 8), (2, 3)],
    "net": [(1, 11), (2, 6), (2, 10)],
}
MATCH = (0, 5, 8)         # events that match a rule, counted from the top of the buffer; the first one is the example
ROW = {"process": 95, "file": 219, "net": 343}  # middle of each group


def n(v):
    return f"{v:.1f}".rstrip("0").rstrip(".")


def curve(x0, y0, x1, y1, bend=.5):
    """An S with level ends."""
    d = (x1 - x0) * bend
    return f"C{n(x0 + d)} {n(y0)} {n(x1 - d)} {n(y1)} {n(x1)} {n(y1)}"


def climb(y0, y1, top, foot):
    """From level y0 up to level y1 with two quarter turns. All lines share the centre top of
    the upper turn, and all lines of a bundle the height foot of the centre of the lower one,
    so they stay equally far apart everywhere."""
    r0, r1 = y0 - foot, top[1] - y1
    x = top[0] - r1
    return f"H{n(x - r0)}A{n(r0)} {n(r0)} 0 0 0 {n(x)} {n(foot)}V{n(top[1])}A{n(r1)} {n(r1)} 0 0 1 {n(top[0])} {n(y1)}"


ICONS = {  # 24 x 24, stroke 1.5
    0: "M3 5.5h18v13H3zM3 9.5h18M5.8 7.5h.01M8.3 7.5h.01",
    1: "M4.5 6c0-1.7 3.4-3 7.5-3s7.5 1.3 7.5 3-3.4 3-7.5 3-7.5-1.3-7.5-3zM4.5 6v12c0 1.7 3.4 3 7.5 3s7.5-1.3 7.5-3V6M4.5 12c0 1.7 3.4 3 7.5 3s7.5-1.3 7.5-3",
    2: "M4 6.5L5.5 8 8 5M4 12.5L5.5 14 8 11M4 18.5L5.5 20 8 17M11.5 6.5H20M11.5 12.5H20M11.5 18.5H20",
}


class Svg:
    def __init__(self, lang, theme):
        self.t, self.c, self.lang, self.out, self.texts = TEXT[lang], THEME[theme], lang, [], []

    def add(self, s):
        self.out.append(s)

    def text(self, x, y, s, size=13, fill="soft", weight=0, anchor="", mono=False, room=None):
        self.texts.append((s, size, weight, mono, room))
        a = f' text-anchor="{anchor}"' if anchor else ""
        w = f' font-weight="{weight}"' if weight else ""
        f = f' font-family="{MONO}"' if mono else ""
        self.add(f'<text x="{n(x)}" y="{n(y)}" font-size="{size}" fill="{self.c[fill]}"{w}{a}{f}>{escape(s)}</text>')

    def label(self, x, y, lines, room, size=15):
        self.text(x, y, lines[0], size, "ink", 600, room=room)
        for i, s in enumerate(lines[1:]):
            self.text(x, y + 19 + 17 * i, s, room=room)

    def path(self, d, stroke, width=1.5, extra=""):
        self.add(f'<path d="{d}" stroke="{self.c[stroke]}" stroke-width="{width}"{extra}/>')

    def draw(self):
        t, c = self.t, self.c
        # zones
        for (x, _), key in ((APP, "apps"), (KERNEL, "kernel"), (EDR, "edr")):
            room = {"apps": 120, "kernel": 480, "edr": 300}[key]
            self.text(x, 26, t[key][0], 17, "ink", 600, room=room)
            self.text(x, 47, t[key][1], room=room)
            if len(t[key]) > 2:
                self.text({"kernel": KERNEL, "edr": EDR}[key][1], 26, t[key][2], anchor="end")
        self.add(f'<rect x="{KERNEL[0]}" y="{TOP}" width="{KERNEL[1] - KERNEL[0]}" height="{BOTTOM - TOP}" rx="10" fill="{c["tint"]}"/>')
        self.add(f'<g fill="none" stroke="{c["edge"]}" stroke-width="1.5">')
        for i in range(3):
            y = TOP + i * (BOX_H + BOX_GAP)
            self.add(f'<rect x="{APP[0]}" y="{y}" width="{APP[1] - APP[0]}" height="{BOX_H}" rx="10"/>')
        self.add(f'<rect x="{EDR[0]}" y="{TOP}" width="{EDR[1] - EDR[0]}" height="{BOTTOM - TOP}" rx="10"/></g>')
        mid = sum(APP) / 2
        self.add(f'<g fill="none" stroke="{c["soft"]}" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">')
        for i in range(3):
            y = TOP + i * (BOX_H + BOX_GAP)
            self.add(f'<path transform="translate({n(mid - 12)} {y + 28})" d="{ICONS[i]}"/>')
        self.add("</g>")
        for i in range(3):
            y = TOP + i * (BOX_H + BOX_GAP)
            self.text(mid, y + 78, t["boxes"][i], 14, "ink", 500, "middle", room=84)

        # system calls: straight, equal, most of them stop at the filter
        def start(box, line):
            return TOP + box * (BOX_H + BOX_GAP) + PITCH * (line + 1)
        passing = {p for k in PASS.values() for p in k}
        d = "".join(f"M{APP[1]} {start(b, i)}H{FILTER}" for b in range(3) for i in range(13) if (b, i) not in passing)
        self.add('<g fill="none">')
        self.path(d, "call", 1.25)

        # events: sorted by kind, then up into the buffer
        bx, by, bw, bh = BUFFER
        quarter = bh / 4
        lanes = [by + quarter / 2 + STEP * i for i in (-1, 0, 1)]
        shared = by + quarter + (bh - quarter) / 2
        lanes += [shared + STEP * i for i in range(-3, 4)]
        strands, k = [], 0
        for kind in ("process", "file", "net"):
            m = len(PASS[kind])
            for i, (b, line) in enumerate(PASS[kind]):
                off = STEP * (i - (m - 1) / 2)
                y0, y1 = start(b, line), ROW[kind] + off
                s = f"M{APP[1]} {y0}H{FILTER}" + curve(FILTER, y0, GROUP, y1)
                if kind == "process":
                    s += f"H{bx}"
                else:
                    s += climb(y1, lanes[k + i], (bx - 8, lanes[-1] + 28), ROW[kind] - 36) + f"H{bx}"
                strands.append(s)
            k += m
        cx, cy = TURN
        after = []
        self.add(f'<rect x="651" y="{STATIONS[0] - 8}" width="78" height="16" rx="4" fill="{c["lane"]}" stroke="{c["main"]}" stroke-width="1.5"/>')
        for y in lanes:
            r = cy - y
            after.append((f"M{bx + bw} {n(y)}H{cx}A{n(r)} {n(r)} 0 0 1 {n(cx + r)} {cy}V", cx + r))
        for i in range(1, len(lanes)):
            self.path(strands[i] + after[i][0] + str(STATIONS[1]), "main")
        for i in MATCH[1:]:  # an alert too, but a repeated or known one
            self.path(f"M{n(after[i][1])} {STATIONS[1]}V{STATIONS[2]}", "hot")
        self.add("</g>")

        # buffer
        L0, R0 = after[-1][1] - 7, after[0][1] + 7
        self.add(f'<rect x="{bx}" y="{by}" width="{bw}" height="{bh}" rx="6" fill="{c["bg"]}"/>')
        self.add(f'<path d="M{bx} {n(by + quarter)}v{n(6 - quarter)}a6 6 0 0 1 6-6h{bw - 12}a6 6 0 0 1 6 6v{n(quarter - 6)}z" fill="{c["lane"]}"/>')
        self.add('<g fill="none">')
        for i, y in enumerate(lanes):
            self.path(f"M{bx + 6} {n(y)}H{bx + bw - 6}", "main" if i else "hot", 3, ' stroke-dasharray="8 4"')
        self.add(f'<rect x="{bx}" y="{by}" width="{bw}" height="{bh}" rx="6" stroke="{c["main"]}" stroke-width="1.5"/>')

        # filter and stations: the same mark, a bar across the stream
        self.add(f'<g stroke="{c["main"]}" stroke-width="3" stroke-linecap="round">')
        self.add(f'<path d="M{FILTER} {TOP - 6}V{BOTTOM + 6}"/>')
        left, right = after[-1][1], after[0][1]
        for y in STATIONS[1:]:
            self.add(f'<path d="M{n(left - 7)} {y}H{n(right + 7)}"/>')
        self.add("</g></g>")
        x = after[0][1]
        self.add('<g fill="none">')
        self.path(strands[0], "hot", 2)
        self.path(after[0][0] + str(STRIP[0] - 7), "hot", 2)
        self.add("</g>")
        self.add(f'<path d="M{n(x)} {STRIP[0] - 1}l-5-9h10z" fill="{c["hot"]}"/>')

        # labels
        self.text((KERNEL[0] + FILTER) / 2, TOP + BOX_H + BOX_GAP / 2 + 4.5, t["calls"], 13, "soft", 0, "middle", room=78)
        for kind in PASS:
            self.label(GROUP, ROW[kind] + 34, t[kind], 128)
        self.label(bx, by + bh + 29, t["buffer"], 122)
        for y, key in zip(STATIONS, ("tree", "rules", "quiet")):
            self.label(LABEL, y + 5, t[key], EDR[1] - LABEL - 16)
            if key in STEPS:
                self.text(LABEL, y + 57, STEPS[key], 13, "hot", mono=True, room=EDR[1] - LABEL - 16)
        for i, s in enumerate(t["limits"]):
            self.text(LABEL, TOP + 31 + 17 * i, s, 13, "soft" if i else "ink", 0 if i else 600, room=EDR[1] - LABEL - 16)
        self.text(FILTER, BOTTOM + 24, t["filter"], 13, "ink", 600, "middle")
        self.label(488, ROW["net"] + 34, t["core"], 116)
        self.path(f"M{LABEL} 164H{EDR[1] - 16}", "edge", 1)
        self.text(APP[1] - 8, 100.5, "id", 13, "hot", 600, "end", mono=True)
        # the alert
        y0, y1 = STRIP
        self.add(f'<rect x="{M}" y="{y0}" width="{W - 2 * M}" height="{y1 - y0}" rx="10" fill="{c["glow"]}"/>')
        words = "".join(f'<tspan font-family="{MONO}" font-size="14">{w}</tspan>' if i % 2 else w for i, w in enumerate(t["alert"].split("`")))
        self.add(f'<text x="{M + 20}" y="{y0 + 32}" font-size="15" fill="{c["ink"]}" font-weight="600">{words}</text>')
        self.text(W - M - 20, y0 + 32, t["output"], anchor="end", room=400)
        parts = [f'<tspan fill="{c["soft"]}">{{</tspan>']
        plain = "{"
        for key, v in JSON:
            parts.append(f'<tspan fill="{c["soft"]}">"{key}":</tspan><tspan fill="{c["hot" if key == "severity" else "ink"]}">{escape(v)}</tspan><tspan fill="{c["soft"]}">,</tspan>')
            plain += f'"{key}":{v},'
        parts.append(f'<tspan fill="{c["soft"]}">…}}</tspan>')
        self.texts.append((plain + "…}", 14, 0, True, W - 2 * M - 40))
        self.add(f'<text x="{M + 20}" y="{y0 + 60}" font-size="14" font-family="{MONO}">{"".join(parts)}</text>')

        title = escape(t["title"])
        head = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {W} {H}" width="{W}" height="{H}" role="img" '
                f'aria-label="{title}" font-family="{SANS}"><title>{title}</title>\n')
        return head + "\n".join(self.out) + "\n</svg>\n"


def check(svg, name):
    """Measures every text with the Windows fonts and compares it with its room."""
    try:
        from PIL import ImageFont
        fonts = pathlib.Path("C:/Windows/Fonts")
        pick = {False: ("segoeui.ttf", "msjh.ttc"), True: ("segoeuib.ttf", "msjhbd.ttc")}
        for s, size, weight, mono, room in svg.texts:
            if mono:
                width = len(s) * size * .62  # Menlo and SF Mono are the widest
            else:
                latin, han = (ImageFont.truetype(str(fonts / f), size * 10) for f in pick[weight >= 600])
                width = sum((han if ord(ch) > 0x2e00 else latin).getlength(ch) for ch in s) / 10 * 1.04
            if size < 13 or room and width > room:
                print(f"{name}: {s!r} needs {width:.0f}, has {room}")
    except (ImportError, OSError):
        pass


for lang in TEXT:
    for theme in THEME:
        svg = Svg(lang, theme)
        data = svg.draw()
        (OUT / f"architecture-{lang}-{theme}.svg").write_text(data, encoding="utf-8", newline="\n")
        if theme == "light":
            check(svg, lang)
