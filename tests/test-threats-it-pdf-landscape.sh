#!/usr/bin/env bash
# PDFs are portrait where a table fits and landscape where it does not (support/scripts/pdf_build.py, landscape.lua):
#   - a narrow table stays on a portrait page; a table too wide for portrait goes to a landscape page, with its
#     heading and lead-in, and the page turns back to portrait after it;
#   - a table too wide even for landscape is set smaller and breaks inside long words, so no column is cut off;
#   - without the weasyprint module it still builds, portrait only, and says so.
# The layout checks need pandoc and a Python with the weasyprint module; without them they are skipped (said so).
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"; cd "$root"
TI="$root/support"
fail=0
check() { local name="$1"; shift; if "$@"; then echo "ok   $name"; else echo "FAIL $name"; fail=1; fi; }
t="$(mktemp -d)"; trap 'rm -rf "$t"' EXIT
mkdir -p "$t/scripts" "$t/bin" "$t/nowp"
cp "$TI/templates/pdf.css" "$t/scripts/pdf.css"
# 11 columns of 11-character words: about 121 characters a row, wider than portrait (about 98), narrower than
# landscape (about 144) at the template's 8.5pt table font
row="|$(for i in 01 02 03 04 05 06 07 08 09 10 11; do printf ' Storage.c%s |' "$i"; done)"
long=$(printf 'x%.0s' $(seq 1 300))
cat > "$t/doc.md" <<EOF
---
title: "Orientation test"
---

Narrow first.

| A | B |
|---|---|
| one | two |

## A wide table

What follows has eleven columns:

| c1 | c2 | c3 | c4 | c5 | c6 | c7 | c8 | c9 | c10 | c11 |
|---|---|---|---|---|---|---|---|---|---|---|
$row

Back to portrait.

| A | B |
|---|---|
| three | four |

## Too wide even for landscape

| id | note |
|---|---|
| $long | short |
EOF

# --- layout, where pandoc and weasyprint are installed --------------------------------------------------
WP_PY=$(sed -n '1s/^#! *//p' "$(command -v weasyprint 2>/dev/null || echo /dev/null)")
if command -v pandoc >/dev/null && [ -n "$WP_PY" ] && "$WP_PY" -E -P -c 'import weasyprint' 2>/dev/null; then
  set +e; out=$(cd "$t" && "$WP_PY" -E -P "$TI/scripts/pdf_build.py" doc.md doc.pdf --css scripts/pdf.css 2>"$t/err"); rc=$?; set -e
  check "it builds (exit 0)" [ "$rc" = 0 ]
  check "it counts the 4 tables" grep -q ": 4 tables" <<<"$out"
  check "the 2 tables too wide for portrait go landscape" grep -q "2 on landscape pages" <<<"$out"
  check "the one too wide for landscape is set smaller" grep -q "(1 in a smaller font" <<<"$out"
  check "pages 2 and 4 are landscape, of 4 (got: $out)" grep -q "; 4 pages, landscape: 2, 4$" <<<"$out"
  if command -v pdfinfo >/dev/null; then
    o=$(pdfinfo -f 1 -l 99 "$t/doc.pdf" | awk '/^Page +[0-9]+ size:/{ printf ($4 > $6 ? "L" : "P") }')
    check "the PDF itself runs portrait, landscape, portrait, landscape (got $o)" [ "$o" = PLPL ]
  else
    echo "skip reading the PDF's own page sizes: pdfinfo is not installed here"
  fi
  html=$(cd "$t" && LANDSCAPE=2 pandoc doc.md --from markdown+pipe_tables+yaml_metadata_block --to html5 --lua-filter "$TI/scripts/landscape.lua")
  heading_moves() { tr '\n' ' ' <<<"$html" | grep -Eq 'class="landscape"> *<h2[^>]*>A wide table</h2> *<p>What follows'; }
  check "the heading and lead-in go with the table" heading_moves
  numbered() { [ "$(grep -o 'data-t="[0-9]*"' <<<"$html" | tr '\n' ' ')" = 'data-t="1" data-t="2" data-t="3" data-t="4" ' ]; }
  check "every table is numbered in order" numbered
else
  echo "skip layout checks: pandoc or a Python with the weasyprint module is not installed here"
fi

# --- no weasyprint module: portrait only, said so ------------------------------------------------------
cat > "$t/bin/pandoc" <<'SH'
#!/bin/sh
while [ $# -gt 0 ]; do [ "$1" = -o ] && { out="$2"; shift; }; shift; done
echo pdf > "$out"
SH
chmod +x "$t/bin/pandoc"
printf 'raise ImportError("no weasyprint here")\n' > "$t/nowp/weasyprint.py"
set +e; out=$(cd "$t" && PATH="$t/bin:$PATH" PYTHONPATH="$t/nowp" python3 "$TI/scripts/pdf_build.py" doc.md plain.pdf --css scripts/pdf.css); rc=$?; set -e
check "without the weasyprint module it still builds (exit 0)" [ "$rc" = 0 ]
check "and says it is portrait only" grep -q "portrait only" <<<"$out"

exit $fail
