"""Lays out the report blocks of ``client_report.build_document`` as one HTML file.

The same file is the HTML report and what the PDF is printed from. It is self-contained: inline CSS,
figures drawn with HTML and CSS, pictures as data URIs, no scripts and nothing fetched. Every text is
escaped here, because most of it comes from the app under test or from a model.

Page headers and footers use CSS page margin boxes (Chrome and Edge 131 or later). An older browser
prints the same pages without them.
"""

from __future__ import annotations

import base64
import html
import re
from typing import Any

from droidreaver.assessment.client_report import finding_facts, image_kind, inline_parts, picture_text

# Severity and certainty colors. Each is always next to its name, never the only signal.
_SEVERITY = {"critical": "#b4232f", "high": "#ec6a4c", "medium": "#f2a600", "low": "#257de0", "info": "#8a94a3",
             "unrated": "#c3cad3"}
_PARTS = {"confirmed_accepted": "#0f6f66", "confirmed": "#1fa899", "hypothesis": "#8a94a3", "inconclusive": "#c3cad3",
          "cov-covered": "#0f6f66", "cov-partial": "#1fa899", "cov-not_applicable": "#c3cad3",
          "cov-gap": "#f2a600", "cov-not_recorded": "#8a94a3"}
_COVERAGE_KEY = {"Covered": "covered", "Partly covered": "partial", "Not applicable": "not_applicable",
                 "Not examined": "gap", "Not recorded": "not_recorded"}
_DARK_TEXT = {"#f2a600", "#c3cad3"}  # fills that need dark text on them

_CSS = """
:root { --ink:#16202c; --muted:#5a6675; --line:#dde2e8; --soft:#f4f6f8; --accent:#0f6f66; --bright:#2dd4bf;
        --night:#0b0e14; --mono:Consolas,"Cascadia Mono","SF Mono",Menlo,"DejaVu Sans Mono","Liberation Mono",monospace; }
* { box-sizing:border-box; -webkit-print-color-adjust:exact; print-color-adjust:exact; }
body { margin:0; color:var(--ink); background:#fff;
       font:10pt/1.5 "Segoe UI",system-ui,-apple-system,Roboto,"Helvetica Neue",Arial,sans-serif; }
main { max-width:52rem; margin:0 auto; padding:0 1.5rem 4rem; }
a { color:inherit; text-decoration:none; }
h1 { font-size:18pt; line-height:1.2; margin:2.4rem 0 1rem; padding-left:.7rem; border-left:5px solid var(--bright); }
h2 { font-size:13pt; line-height:1.3; margin:1.6rem 0 .5rem; }
h3 { font-size:10.5pt; margin:1.2rem 0 .35rem; }
h3 .by, .by { font-weight:400; font-size:8pt; color:var(--muted); margin-left:.5rem; }
p { margin:.3rem 0 .6rem; white-space:pre-wrap; overflow-wrap:anywhere; }
.note { color:var(--muted); font-size:8.5pt; }
ul, ol { margin:.3rem 0 .8rem; padding-left:1.25rem; }
li { margin:.2rem 0; overflow-wrap:anywhere; white-space:pre-wrap; }
li::marker { color:var(--accent); }
ol.steps { list-style:none; padding:0; counter-reset:step; }
ol.steps > li { counter-increment:step; position:relative; padding:.1rem 0 .1rem 2rem; margin:.4rem 0; }
ol.steps > li::before { content:counter(step); position:absolute; left:0; top:.1rem; width:1.35rem; height:1.35rem;
  border-radius:50%; background:var(--accent); color:#fff; font-size:8pt; font-weight:700; text-align:center;
  line-height:1.35rem; }
code { font-family:var(--mono); font-size:.9em; background:var(--soft); border:1px solid var(--line); border-radius:3px;
       padding:0 .25em; white-space:pre-wrap; }
table { border-collapse:collapse; width:100%; margin:.5rem 0 1rem; font-size:9pt; table-layout:fixed; }
th, td { border-bottom:1px solid var(--line); padding:.4rem .5rem; text-align:left; vertical-align:top;
         overflow-wrap:break-word; }
td { white-space:pre-wrap; }
thead th { background:var(--soft); font-size:8pt; color:var(--muted); font-weight:600; }
table.kv th { width:28%; font-weight:600; color:var(--muted); overflow-wrap:break-word; }
table.kv td { overflow-wrap:anywhere; }
td.mono { font-family:var(--mono); font-size:7.8pt; overflow-wrap:anywhere; }
td.ref { font-weight:700; white-space:nowrap; }
.dot { display:inline-block; width:.6rem; height:.6rem; border-radius:50%; margin-right:.4rem; vertical-align:-.03rem; }

.tiles { display:grid; grid-template-columns:repeat(4,1fr); gap:.7rem; margin:1rem 0; }
.tile { border:1px solid var(--line); border-top:3px solid var(--accent); border-radius:4px; padding:.6rem .75rem; }
.tile .l { font-size:8.5pt; color:var(--muted); }
.tile .v { font-size:22pt; font-weight:650; line-height:1.15; }
.tile .s { font-size:8pt; color:var(--muted); }
.half { display:inline-block; vertical-align:top; width:47.5%; }
.half + .half { margin-left:4%; }
.fig { margin:.6rem 0 1rem; }
.fig .t { font-weight:600; font-size:9.5pt; margin-bottom:.5rem; }
.fig .note { margin:.5rem 0 0; }
.bar { display:grid; grid-template-columns:6.2rem 1fr; align-items:center; gap:.6rem; margin:.28rem 0; font-size:9pt; }
.bar.wide { grid-template-columns:13rem 1fr; }
.bar.wide .n { font-family:var(--mono); font-size:8pt; }
.bar .track { display:flex; align-items:center; gap:2px; border-left:1px solid #c2c8d0; }
.bar .fill { height:.8rem; }
.bar .fill:last-of-type { border-radius:0 4px 4px 0; }
.bar .c { margin-left:.4rem; font-variant-numeric:tabular-nums; }
.split { display:flex; gap:2px; height:28px; }
.split div { border-radius:4px; font-size:9pt; font-weight:600; line-height:28px; padding-left:.5rem; min-width:1.5rem; }
.legend { display:flex; flex-wrap:wrap; gap:.25rem 1rem; margin-top:.5rem; font-size:8.5pt; }

.finding { border:1px solid var(--line); border-left:6px solid var(--sev); border-radius:4px; margin:1.8rem 0 .8rem;
           padding:.8rem 1rem .7rem; background:#fff; }
.finding h2 { margin:.35rem 0 .6rem; font-size:14pt; }
.chips { display:flex; flex-wrap:wrap; gap:.4rem; font-size:8.5pt; }
.chip { border:1px solid var(--line); border-radius:99px; padding:.08rem .6rem; background:var(--soft); }
.chip.sev { background:#fff; border-color:var(--sev); font-weight:650; }
.chip.proven { background:#e3f6f3; border-color:var(--accent); }
.facts { display:grid; grid-template-columns:6rem 1fr; gap:.12rem .6rem; font-size:8.5pt; }
.facts dt { color:var(--muted); } .facts dd { margin:0; overflow-wrap:anywhere; } .facts .mono { font-family:var(--mono); }

.code { border:1px solid var(--line); border-radius:5px; margin:.5rem 0 .9rem; font-family:var(--mono); font-size:8pt;
        line-height:1.5; }
.code .bar-t { background:#e9edf1; padding:.25rem .7rem; font-size:7.8pt; color:#3b4754; overflow-wrap:anywhere;
               border-radius:4px 4px 0 0; }
.code .body { background:#f8fafb; padding:.45rem 0; border-radius:0 0 4px 4px; }
.ln { display:flex; padding-right:.7rem; }
.ln b { flex:0 0 3.4rem; font-weight:400; color:#8b96a3; text-align:right; padding-right:.8rem; }
.ln span { flex:1; min-width:0; white-space:pre-wrap; overflow-wrap:anywhere; }
.ln.nonum { padding-left:.8rem; }
.ln.hit { background:#fff1cc; box-shadow:inset 3px 0 0 #f2a600; }
.k { color:#7a2ea0; } .s { color:#0b6e4f; } .m { color:#6b7683; font-style:italic; } .a { color:#9a5b00; }
.code + .note, .code-note { margin-top:-.6rem; }
.term .bar-t { background:#1c2432; color:#c9d1d9; }
.term .body { background:var(--night); color:#e6edf3; padding:.55rem .8rem; border-radius:0; white-space:pre-wrap;
              overflow-wrap:anywhere; }
.term .out { background:#141a24; color:#a9b4c0; border-top:1px solid #273040; }
.term > :last-child { border-radius:0 0 4px 4px; }
.panel { background:#eef8f6; border-left:4px solid var(--accent); border-radius:0 4px 4px 0; padding:.5rem 1rem; }
.panel > :last-child { margin-bottom:.2rem; }

.shots { display:flex; flex-wrap:wrap; gap:.9rem; margin:.5rem 0 1rem; }
.shots figure { margin:0; flex:0 1 31%; min-width:8rem; }
.shots figure.wide { flex-basis:64%; }
.shots img { display:block; max-width:100%; max-height:105mm; border:1px solid #c2c8d0; border-radius:6px; }
.shots figcaption { font-size:8pt; color:var(--muted); margin-top:.35rem; overflow-wrap:anywhere; }

.cover { background:var(--night); color:#e6edf3; padding:22mm 20mm 16mm; min-height:100vh; display:flex;
         flex-direction:column; }
.cover .brand { display:flex; justify-content:space-between; align-items:center; font-weight:700; font-size:12pt; }
.cover .brand em { font-style:normal; color:var(--bright); }
.classification { border:1px solid var(--bright); color:var(--bright); border-radius:3px; padding:.12rem .7rem;
                  font-size:9pt; font-weight:600; overflow-wrap:anywhere; }
.cover .title { font-size:32pt; line-height:1.12; font-weight:700; margin:30mm 0 .6rem; max-width:15ch; white-space:normal; }
.cover .subtitle { font-family:var(--mono); font-size:13pt; color:var(--bright); margin:0 0 1.6rem; overflow-wrap:anywhere; }
.banner { background:#33260a; color:#ffd88a; border-left:4px solid #f2a600; padding:.55rem .9rem; margin:0 0 1.4rem;
          border-radius:0 4px 4px 0; }
.cover .heads { display:flex; gap:14mm; margin:0 0 1.4rem; }
.cover .heads span { display:block; font-size:8.5pt; color:#8b949e; }
.cover .heads strong { font-size:19pt; font-weight:650; }
.cover table { margin-top:auto; font-size:8.5pt; }
.cover th, .cover td { border-color:#273040; padding:.3rem .5rem; }
.cover table.kv th { color:#8b949e; }
nav.toc { margin:1.2rem 0 0; font-size:9pt; columns:2; column-gap:10mm; color:#c9d1d9; }
nav.toc a { display:block; padding:.1rem 0; }

@media (max-width:44rem) { .tiles { grid-template-columns:repeat(2,1fr); } .half { width:100%; margin:0 !important; } }
@media print {
  body { font-size:9.5pt; }
  main { max-width:none; padding:0; }
  .cover { page:cover; height:297mm; min-height:0; overflow:hidden; break-after:page; }
  h1 { margin-top:1.8rem; }
  h1.new { break-before:page; margin-top:0; }
  h1, h2, h3, .bar-t, .finding, .finding + .note { break-after:avoid; }
  p, li { orphans:3; widows:3; }
  tr, li, .tile, .fig, .finding, .panel, .shots figure, .ln, .code.keep { break-inside:avoid; }
  thead { display:table-header-group; }
}
"""


def _h(text: Any) -> str:
    return html.escape(str(text if text is not None else ""), quote=True)


def _css_string(text: str) -> str:
    """``text`` as a CSS string. Every character that is not a plain letter, digit or space is escaped."""
    return '"' + "".join(c if c.isascii() and (c.isalnum() or c == " ") else f"\\{ord(c):x} "
                         for c in text if ord(c) >= 32) + '"'


def _page_css(classification: str, subject: str, session_id: str) -> str:
    left = _css_string(f"{classification.upper()} · {subject}")
    style = 'font:7.5pt "Segoe UI",system-ui,Arial,sans-serif; color:#5a6675;'
    return (f"@page {{ size:A4; margin:16mm 16mm 18mm; @bottom-left {{ content:{left}; {style} width:75%; }} "
            f"@bottom-right {{ content:counter(page) \" / \" counter(pages); {style} }} "
            f"@top-right {{ content:{_css_string(session_id)}; {style} }} }}\n"
            "@page cover { margin:0; @bottom-left { content:none; } @bottom-right { content:none; } "
            "@top-right { content:none; } }\n")


def _t(text: Any) -> str:
    """Escaped text with `code` and **bold** marks turned into elements."""
    tags = {"code": "code", "bold": "strong"}
    return "".join(f"<{tags[k]}>{_h(v)}</{tags[k]}>" if k in tags else _h(v)
                   for k, v in inline_parts(str(text if text is not None else "")))


def _breakable(text: Any) -> str:
    """Class names and paths may wrap after a dot or slash instead of in the middle of a word."""
    return re.sub(r"([./$_]|::)", r"\1<wbr>", str(text)) if not re.search(r"[<>&\"']", str(text)) else _h(text)


# -- code -----------------------------------------------------------------------------------

_KEYWORDS = ("abstract boolean break byte case catch char class const continue default do double else enum extends "
             "false final finally float for function if implements import instanceof int interface let long native new "
             "null override package private protected public return short static super switch synchronized this throw "
             "throws true try val var void volatile when while").split()
_TOKEN_RE = re.compile(
    r"(?P<m>//[^\n]*|/\*.*?\*/|<!--.*?-->)|(?P<s>\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*')|(?P<a>@[A-Za-z]\w*)"
    r"|(?P<k>\b(?:" + "|".join(_KEYWORDS) + r")\b)")


def _highlight(line: str) -> str:
    out, at = [], 0
    for m in _TOKEN_RE.finditer(line):
        out.append(_h(line[at:m.start()]) + f'<span class="{m.lastgroup}">{_h(m.group())}</span>')
        at = m.end()
    return "".join(out) + _h(line[at:])


def _code(d: dict[str, Any]) -> str:
    note = f'<p class="note code-note">{_t(d["note"])}</p>' if d.get("note") else ""
    lines = d["code"].split("\n")
    keep = " keep" if len(lines) + str(d.get("output") or "").count("\n") <= 30 else ""
    title = f'<div class="bar-t">{_h(d["title"])}</div>' if d.get("title") else ""
    if d["kind"] == "command":
        out = f'<div class="body out">{_h(d["output"])}</div>' if d.get("output") else ""
        return f'<div class="code term{keep}">{title}<div class="body">{_h(d["code"])}</div>{out}</div>{note}'
    start, marked = d.get("start"), d.get("marked")
    # Redaction can join lines (a private key); then the numbers no longer fit, so leave them out.
    if start is None or d.get("end") != start + len(lines) - 1:
        start = marked = None
    paint = _highlight if d["kind"] == "code" else _h
    rows = []
    for i, line in enumerate(lines):
        n = start + i if start is not None else None
        hit = " hit" if marked and n is not None and marked[0] <= n <= marked[1] else ""
        number = f"<b>{n}</b>" if n is not None else ""
        rows.append(f'<div class="ln{hit}{"" if number else " nonum"}">{number}<span>{paint(line) or "&#8203;"}</span></div>')
    return f'<div class="code{keep}">{title}<div class="body">{"".join(rows)}</div></div>{note}'


# -- figures --------------------------------------------------------------------------------


def _bars(d: dict[str, Any]) -> str:
    top = max([r["value"] + r["suggested"] for r in d["rows"]] + [1])
    out = []
    for r in d["rows"]:
        color = _SEVERITY.get(r["key"], "#1fa899")
        hatch = f"repeating-linear-gradient(135deg,{color} 0 3px,{color}66 3px 6px)"
        fills = "".join(f'<div class="fill" style="width:{n / top * 85:.1f}%;background:{fill}"></div>'
                        for n, fill in ((r["value"], color), (r["suggested"], hatch)) if n)
        out.append(f'<div class="bar{" wide" if d.get("mono") else ""}"><span class="n">{_h(r["label"])}</span>'
                   f'<span class="track">{fills}<span class="c">{r["value"] + r["suggested"]}</span></span></div>')
    return _figure(d, "".join(out))


def _split(d: dict[str, Any]) -> str:
    parts = "".join(
        f'<div style="flex:{p["value"]} 1 0;background:{_PARTS[p["key"]]};'
        f'color:{"#16202c" if _PARTS[p["key"]] in _DARK_TEXT else "#fff"}">{p["value"]}</div>' for p in d["parts"])
    legend = "".join(f'<span><i class="dot" style="background:{_PARTS[p["key"]]}"></i>{_h(p["label"])}</span>'
                     for p in d["parts"])
    return _figure(d, f'<div class="split">{parts}</div><div class="legend">{legend}</div>')


def _figure(d: dict[str, Any], body: str) -> str:
    note = f'<p class="note">{_h(d["note"])}</p>' if d.get("note") else ""
    return f'<div class="fig{" half" if d.get("half") else ""}"><div class="t">{_h(d["title"])}</div>{body}{note}</div>'


def _shots(items: list[dict[str, Any]], pictures: dict[str, bytes], first: int) -> str:
    out = []
    for i, p in enumerate(items, first):
        data = pictures.get(p["id"]) or b""
        kind = image_kind(data)
        img = (f'<img alt="{_h(p.get("caption") or "Screenshot")}" '
               f'src="data:image/{kind};base64,{base64.b64encode(data).decode("ascii")}">' if kind else "")
        wide = " class=\"wide\"" if (p.get("width") or 0) > (p.get("height") or 1) or not kind else ""
        out.append(f"<figure{wide}>{img}<figcaption><strong>Figure {i}.</strong> {_h(picture_text(p, bool(kind)))}"
                   "</figcaption></figure>")
    return '<div class="shots">' + "".join(out) + "</div>"


# -- blocks ---------------------------------------------------------------------------------


def _dot(color: str) -> str:
    return f'<i class="dot" style="background:{color}"></i>'


def _cell(value: Any, kind: str | None) -> str:
    if kind == "severity":
        name = str(value).split(" (")[0]
        key = {"Informational": "info", "Not rated": "unrated"}.get(name, name.lower())
        return f"<td>{_dot(_SEVERITY.get(key, _SEVERITY['unrated']))}{_h(value)}</td>"
    if kind == "coverage":
        return f"<td>{_dot(_PARTS['cov-' + _COVERAGE_KEY.get(str(value), 'not_recorded')])}{_h(value)}</td>"
    if kind == "ref":
        return f'<td class="ref"><a href="#{_h(str(value).lower())}">{_h(value)}</a></td>'
    if kind == "mono":
        return f'<td class="mono">{_breakable(value)}</td>'
    return f"<td>{_t(value)}</td>"


def _table(b: tuple) -> str:
    opts = b[3] if len(b) > 3 else {}
    kinds = opts.get("kinds") or [None] * len(b[1])
    cols = "".join(f'<col style="width:{w}%">' for w in opts.get("widths") or [])
    return ("<table>" + (f"<colgroup>{cols}</colgroup>" if cols else "") + "<thead><tr>"
            + "".join(f"<th>{_h(x)}</th>" for x in b[1]) + "</tr></thead><tbody>"
            + "".join("<tr>" + "".join(_cell(x, k) for x, k in zip(row, kinds)) + "</tr>" for row in b[2])
            + "</tbody></table>")


def _kv(rows: list[tuple[str, Any]], show=_t) -> str:
    return '<table class="kv">' + "".join(f"<tr><th>{_h(k)}</th><td>{show(v)}</td></tr>" for k, v in rows) + "</table>"


def _finding(d: dict[str, Any]) -> str:
    chips = (f'<span class="chip sev">{_dot(_SEVERITY[d["severity"]])}{_h(d["severity_text"])}</span>'
             f'<span class="chip">{_h(d["status"])}</span><span class="chip">Confidence: {_h(d["confidence"])}</span>'
             f'<span class="chip{" proven" if d["proven"] else ""}">{_h(d["live"][:1].upper() + d["live"][1:])}</span>')
    facts = "".join(f'<dt>{_h(k)}</dt><dd{" class=mono" if k in ("Component", "Identifier", "CVSS vector") else ""}>'
                    f"{_breakable(v)}</dd>" for k, v in finding_facts(d)
                    if k not in ("Severity", "Status", "Confidence", "Live test"))
    return (f'<section class="finding" id="f{d["n"]}" style="--sev:{_SEVERITY[d["severity"]]}">'
            f'<div class="chips">{chips}</div><h2>F{d["n"]}. {_h(d["title"])}</h2><dl class="facts">{facts}</dl></section>')


def _cover(d: dict[str, Any], sections: list[str]) -> str:
    heads = "".join(f"<div><span>{_h(k)}</span><strong>{_h(v)}</strong></div>" for k, v in d["figures"])
    toc = "".join(f'<a href="#s{i}">{_h(x)}</a>' for i, x in enumerate(sections, 1))
    return ('<section class="cover"><div class="brand"><span>Droid<em>Reaver</em></span>'
            f'<span class="classification">{_h(d["classification"])}</span></div>'
            f'<p class="title">{_h(d["title"])}</p><p class="subtitle">{_h(d["subtitle"])}</p>'
            + (f'<div class="banner">{_h(d["banner"])}</div>' if d["banner"] else "")
            + f'<div class="heads">{heads}</div>{_kv(d["rows"], _h)}<nav class="toc">{toc}</nav></section>')


class _Counter:
    section = 0
    picture = 1


def _blocks(blocks: list[tuple], pictures: dict[str, bytes], at: _Counter) -> list[str]:
    out: list[str] = []
    for b in blocks:
        kind = b[0]
        if kind == "h1":
            at.section += 1
            new = ' class="new"' if len(b) > 2 and b[2].get("new_page") else ""
            out.append(f'<h1{new} id="s{at.section}">{_h(b[1])}</h1>')
        elif kind == "h2":
            out.append(f"<h2>{_h(b[1])}</h2>")
        elif kind == "h3":
            by = f'<span class="by">{_h(b[2])}</span>' if len(b) > 2 and b[2] else ""
            out.append(f"<h3>{_h(b[1])}{by}</h3>")
        elif kind == "p":
            out.append(f"<p>{_t(b[1])}</p>")
        elif kind == "note":
            out.append(f'<p class="note">{_t(b[1])}</p>')
        elif kind == "bullets":
            out.append("<ul>" + "".join(f"<li>{_t(x)}</li>" for x in b[1]) + "</ul>")
        elif kind == "steps":
            out.append('<ol class="steps">' + "".join(f"<li>{_t(x)}</li>" for x in b[1]) + "</ol>")
        elif kind == "kv":
            out.append(_kv(b[1]))
        elif kind == "table":
            out.append(_table(b))
        elif kind == "finding":
            out.append(_finding(b[1]))
        elif kind == "code":
            out.append(_code(b[1]))
        elif kind == "panel":
            out.append('<div class="panel">' + "".join(_blocks(b[1], pictures, at)) + "</div>")
        elif kind == "tiles":
            out.append('<div class="tiles">' + "".join(
                f'<div class="tile"><div class="l">{_h(t["label"])}</div><div class="v">{_h(t["value"])}</div>'
                f'<div class="s">{_h(t["sub"])}</div></div>' for t in b[1]) + "</div>")
        elif kind == "bars":
            out.append(_bars(b[1]))
        elif kind == "split":
            out.append(_split(b[1]))
        elif kind == "figure":
            out.append(_shots(b[1], pictures, at.picture))
            at.picture += len(b[1])
        else:
            raise ValueError(f"unknown report block {kind!r}")
    return out


def render(blocks: list[tuple], session_id: str, pictures: dict[str, bytes]) -> str:
    """The whole document. ``blocks[0]`` is the cover."""
    cover = blocks[0][1]
    body = _blocks(blocks[1:], pictures, _Counter())
    return "\n".join([
        "<!DOCTYPE html>", '<html lang="en">', "<head>", '<meta charset="utf-8">',
        '<meta name="viewport" content="width=device-width, initial-scale=1">',
        "<meta http-equiv=\"Content-Security-Policy\" "
        "content=\"default-src 'none'; style-src 'unsafe-inline'; img-src data:\">",
        f"<title>{_h(cover['title'])}: {_h(cover['subtitle'])}</title>",
        f"<style>{_page_css(cover['classification'], cover['subtitle'], session_id)}{_CSS}</style>",
        "</head>", "<body>", _cover(cover, [b[1] for b in blocks if b[0] == "h1"]), "<main>", *body,
        "</main>", "</body>", "</html>"]) + "\n"
