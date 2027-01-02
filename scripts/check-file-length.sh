#!/bin/sh
# Fails when a file somebody writes by hand has more than 1,000 lines. Aim for under 500: split a file by what its
# parts do. Generated files, marked `linguist-generated` in .gitattributes, do not count.
set -eu
cd "$(dirname "$0")/.."
long=$(git ls-files | git check-attr --stdin linguist-generated | sed -n 's/: linguist-generated: unspecified$//p' |
  while read -r file; do
    lines=$(wc -l < "$file")
    if [ "$lines" -gt 1000 ]; then echo "$file has $lines lines; the limit is 1,000"; fi
  done)
if [ -n "$long" ]; then
  echo "$long"
  exit 1
fi
