#!/usr/bin/env bash
# Run as root from a trusted release directory with frontend/dist on Rocky.
# Only publish backwards-compatible UI updates. nginx configuration is separate.
set -euo pipefail
export LC_ALL=C
web=/var/www/sftp-manager
src=frontend/dist
state=/var/lib/sftpm-ui-releases
test "$(id -u)" = 0
[[ $# == 0 || ( $# == 1 && $1 == --hotfix ) ]] || exit 1
test "$(realpath -e "$web/assets")" = "$web/assets"
test -f "$web/index.html" && test ! -L "$web/index.html" || exit 1
install -d -m700 "$state"
exec 9>"$state/lock"
flock -n 9
release=$(mktemp -d "$state/release.XXXXXXXX")
cp "$web/index.html" "$release/previous.html"
validate() {
  [[ "$1" =~ ^[A-Za-z0-9_-]+-[A-Za-z0-9_-]+\.(js|css)$ ]] || exit 1
}
for file in "$src"/assets/*; do
  name=${file##*/}
  validate "$name"
  test -f "$file" && test ! -L "$file" || exit 1
  echo "$name" >> "$release/current"
  dest="$web/assets/$name"
  test ! -L "$dest"
  if test -e "$dest"; then
    cmp "$file" "$dest"
  else
    tmp=$(mktemp "$web/assets/.publish.XXXXXXXX")
    install -m644 "$file" "$tmp"
    chcon --reference="$web/index.html" "$tmp"
    mv -T "$tmp" "$dest"
  fi
done
grep -q 'src="/assets/' "$src/index.html"
while read -r name; do
  grep -Fxq "$name" "$release/current"
done < <(grep -Eo '(src|href)="/assets/[^"]+' "$src/index.html" | cut -d/ -f3)
if test -f "$state/current" && cmp -s "$src/index.html" "$web/index.html"; then
  cmp "$state/current" "$release/current"
  exit 0
fi
# Only age out files recorded by this publisher, never unrelated site files.
if test -f "$state/current"; then
  cp "$state/current" "$release/previous"
  # A corrective build during the same rollout must also protect pre-rollout tabs.
  if [[ ${1:-} == --hotfix && -f "$state/previous" ]]; then
    sort -u "$state/current" "$state/previous" > "$release/previous"
  fi
else
  for file in "$web"/assets/*; do
    name=${file##*/}
    validate "$name"
    echo "$name" >> "$release/previous"
  done
fi
tmp=$(mktemp "$web/.publish.XXXXXXXX")
install -m644 "$src/index.html" "$tmp"
chcon --reference="$web/index.html" "$tmp"
mv -T "$tmp" "$web/index.html"
if test -f "$state/previous"; then
  while read -r name; do
    validate "$name"
    if ! grep -Fxq "$name" "$release/current" "$release/previous"; then
      test ! -L "$web/assets/$name"
      if test -f "$web/assets/$name"; then unlink "$web/assets/$name"; fi
    fi
  done < "$state/previous"
fi
for list in previous current; do
  cp "$release/$list" "$state/$list.next"
  mv -T "$state/$list.next" "$state/$list"
done
echo "Published UI. Previous entry point saved in $release"
