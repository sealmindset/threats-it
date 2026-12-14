#!/usr/bin/env bash
# PDFs are portrait where a table fits and landscape where it does not (support/scripts/pdf_build.py, landscape.lua):
#   - a narrow table stays on a portrait page; a table too wide for portrait goes to a landscape page, with its
#     heading and lead-in, and the page turns back to portrait after it;
#   - a table too wide for Letter landscape goes to an 11x17 landscape page;
#   - a table too wide even for 11x17 is set smaller and breaks inside long words, so no column is cut off;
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
# 16 such columns: about 176 characters, wider than Letter landscape, narrower than 11x17 (about 260)
row16="|$(for i in $(seq -w 1 16); do printf ' Storage.c%s |' "$i"; done)"
head16="|$(for i in $(seq 1 16); do printf ' h%s |' "$i"; done)"
sep16="|$(for i in $(seq 1 16); do printf -- '---|'; done)"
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

## Wider still

$head16
$sep16
$row16

Back to portrait again.

## Too wide even for 11x17

| id | note |
|---|---|
| $long | short |
EOF

# --- Windows paths print as written: pandoc's raw_tex would read "\inetpub" as a LaTeX command and drop it -----
FROM=$(sed -n 's/^FROM = "\(.*\)"$/\1/p' "$TI/scripts/pdf_build.py")
check "pdf_build.py reads Markdown with raw_tex off (got $FROM)" grep -q -- '-raw_tex' <<<"$FROM"
if command -v pandoc >/dev/null; then
  cat > "$t/paths.md" <<'EOF'
Path C:\inetpub\wwwroot\web.config and \Windows\WinSxS\x86 on one line.
EOF
  ph=$(pandoc "$t/paths.md" --from "$FROM" --to html5)
  check "a Windows path prints as written" grep -qF 'C:\inetpub\wwwroot\web.config' <<<"$ph"
  check "a path that starts with a backslash prints as written" grep -qF '\Windows\WinSxS\x86' <<<"$ph"
else
  echo "skip the Windows path render: pandoc is not installed here"
fi

# --- "--" prints as typed (1.23.0): pandoc's smart typography made it an en dash, outside code spans -------------
check "pdf_build.py reads Markdown with smart typography off (got $FROM)" grep -q -- '-smart' <<<"$FROM"
cat > "$t/dashes.md" <<'EOF'
Revision example-app--0000033 starts with npm run dev -- --host 0.0.0.0 here.
EOF
if command -v pandoc >/dev/null; then
  dh=$(pandoc "$t/dashes.md" --from "$FROM" --to html5 | tr '\n' ' ')   # pandoc wraps its HTML lines
  check "a revision id keeps its double hyphen in the HTML" grep -qF 'example-app--0000033' <<<"$dh"
  check "a command's flags keep their double hyphens in the HTML" grep -qF 'npm run dev -- --host 0.0.0.0' <<<"$dh"
  check "no en dash is made" bash -c '! grep -q "–" <<<"$1"' _ "$dh"
else
  echo "skip the double-hyphen render: pandoc is not installed here"
fi

# --- layout, where pandoc and weasyprint are installed --------------------------------------------------
WP_PY=$(sed -n '1s/^#! *//p' "$(command -v weasyprint 2>/dev/null || echo /dev/null)")
if command -v pandoc >/dev/null && [ -n "$WP_PY" ] && "$WP_PY" -E -P -c 'import weasyprint' 2>/dev/null; then
  set +e; out=$(cd "$t" && "$WP_PY" -E -P "$TI/scripts/pdf_build.py" doc.md doc.pdf --css scripts/pdf.css 2>"$t/err"); rc=$?; set -e
  check "it builds (exit 0)" [ "$rc" = 0 ]
  check "it counts the 5 tables" grep -q ": 5 tables" <<<"$out"
  check "the 3 tables too wide for portrait go landscape, 2 of them 11x17" grep -q "3 on landscape pages, 2 of them 11x17" <<<"$out"
  check "the one too wide for 11x17 is set smaller" grep -q "(1 in a smaller font" <<<"$out"
  check "page 2 is Letter landscape, pages 4 and 6 are 11x17, of 6 (got: $out)" grep -q "; 6 pages, landscape: 2, 11x17: 4, 6$" <<<"$out"
  if command -v pdfinfo >/dev/null; then
    # P portrait Letter, L Letter landscape (792 x 612 pt), X 11x17 landscape (1224 x 792 pt)
    o=$(pdfinfo -f 1 -l 99 "$t/doc.pdf" | awk '/^Page +[0-9]+ size:/{ printf ($4 <= $6 ? "P" : $4 > 1000 ? "X" : "L") }')
    check "the PDF itself runs P L P X P X (got $o)" [ "$o" = PLPXPX ]
  else
    echo "skip reading the PDF's own page sizes: pdfinfo is not installed here"
  fi
  html=$(cd "$t" && LANDSCAPE=2,4 LEDGER=4 pandoc doc.md --from "$FROM" --to html5 --lua-filter "$TI/scripts/landscape.lua")
  heading_moves() { tr '\n' ' ' <<<"$html" | grep -Eq 'class="landscape"> *<h2[^>]*>A wide table</h2> *<p>What follows'; }
  check "the heading and lead-in go with the table" heading_moves
  numbered() { [ "$(grep -o 'data-t="[0-9]*"' <<<"$html" | tr '\n' ' ')" = 'data-t="1" data-t="2" data-t="3" data-t="4" data-t="5" ' ]; }
  ledger_class() { tr '\n' ' ' <<<"$html" | grep -Eq 'class="ledger"> *<h2[^>]*>Wider still</h2>'; }
  check "a table bound for 11x17 is wrapped as such, with its heading" ledger_class
  check "every table is numbered in order" numbered
  # The PDF itself keeps "--" (1.23.0): read back with pdftotext where it is installed
  set +e; (cd "$t" && "$WP_PY" -E -P "$TI/scripts/pdf_build.py" dashes.md dashes.pdf --css scripts/pdf.css >/dev/null 2>"$t/err-d"); rc=$?; set -e
  check "the double-hyphen document builds (exit 0)" [ "$rc" = 0 ]
  if command -v pdftotext >/dev/null; then
    pt=$(pdftotext "$t/dashes.pdf" - 2>/dev/null | tr '\n' ' ')
    check "the PDF keeps the revision id's double hyphen" grep -qF 'example-app--0000033' <<<"$pt"
    check "the PDF keeps the command's double hyphens" grep -qF 'npm run dev -- --host 0.0.0.0' <<<"$pt"
  else
    echo "skip reading the PDF's text back: pdftotext is not installed here (the HTML stage above checks the same)"
  fi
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
