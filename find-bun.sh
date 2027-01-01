# Puts a Bun that is new enough first in the PATH, for start.sh and release.sh. An older one elsewhere on the computer is left alone.
new_bun() { local v a b; v=$("$1" --version 2>/dev/null) || return 1; IFS=. read -r a b _ <<<"$v"; [[ "$a" =~ ^[0-9]+$ && "$b" =~ ^[0-9]+$ ]] && (( a > 1 || (a == 1 && b >= 5) )); }
find_bun() {
  local d; ! new_bun bun || return 0
  for d in "$HOME/.bun/bin" "$PWD"/../experiments/.tools/bun-darwin-*; do if [ -x "$d/bun" ] && new_bun "$d/bun"; then PATH="$d:$PATH"; return 0; fi; done
  return 1
}
