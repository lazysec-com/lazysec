# Used by release.sh here and in lazysec-modules. Proposes a version from the commits since the last one.
#   feat: something new        0.6.0 -> 0.7.0
#   fix: or any other label    0.6.0 -> 0.6.1
#   feat!: or BREAKING CHANGE  1.2.0 -> 2.0.0, and before 1.0 the same as feat
# A commit without a label counts as something new: a version that is a little too high does no harm.
is_version() { [[ "$1" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; }
newer() { awk -v a="$1" -v b="$2" 'BEGIN { split(a, x, "."); split(b, y, "."); for (i = 1; i <= 3; i++) if (x[i] + 0 != y[i] + 0) exit !(x[i] + 0 > y[i] + 0); exit 1 }'; }

# LAST RANGE [FILES]: shows the commits, and sets "next".
count_up() {
  local hash subject kind level=0 a b c any='^[a-z]+(\([^)]*\))?' feat='^feat(\([^)]*\))?:' fix='^(fix|perf)(\([^)]*\))?:'
  echo "Since $1:"
  while IFS=$'\t' read -r hash subject; do
    [ -n "$hash" ] || continue
    if [[ "$subject" =~ $any!: ]] || [[ "$(git log -1 --format=%b "$hash")" == *'BREAKING CHANGE:'* ]]; then kind=breaking; level=3
    elif [[ "$subject" =~ $feat ]]; then kind=new; [ $level -ge 2 ] || level=2
    elif [[ "$subject" =~ $fix ]]; then kind=fixed; [ $level -ge 1 ] || level=1
    elif [[ "$subject" =~ $any: ]]; then kind=other; [ $level -ge 1 ] || level=1
    else kind='no label'; [ $level -ge 2 ] || level=2; fi
    printf '  %-9s %s\n' "$kind" "$subject"
  done <<<"$(git log --format='%h%x09%s' "$2" -- "${@:3}")"
  IFS=. read -r a b c <<<"$1"
  case $level in 0) next=$1;; 1) next=$a.$b.$((c + 1));; 2) next=$a.$((b + 1)).0;; 3) if [ "$a" = 0 ]; then next=0.$((b + 1)).0; else next=$((a + 1)).0.0; fi;; esac
}

# LAST: Enter takes "next"; another version may be typed. Sets "version".
choose() {
  local a
  while :; do
    read -r -p "Next version: $next. Enter to accept, another number, or n to stop: " a || { echo; return 1; }
    case "$a" in '' | y | yes) version=$next;; n | no) return 1;; *) version=$a;; esac
    if ! is_version "$version"; then echo "That is not a version, such as $next"; elif [ "$version" != "$next" ] && ! newer "$version" "$1"; then echo "It must be newer than $1"; else return 0; fi
  done
}

# REPOSITORY COMMIT: waits for the checks.
checked() {
  local run='' _
  echo "Waiting for the checks on GitHub..."
  for _ in $(seq "${LAZYSEC_TRIES:-60}"); do run=$(gh run list -R "$1" --workflow check.yml --commit "$2" --json databaseId --jq '.[0].databaseId // empty'); [ -z "$run" ] || break; sleep 5; done
  [ -n "$run" ] || { echo "STOP: GitHub did not start the checks." >&2; return 1; }
  gh run watch "$run" -R "$1" >/dev/null || true
  [ "$(gh run list -R "$1" --workflow check.yml --commit "$2" --json conclusion --jq '.[0].conclusion')" = success ] || { echo "STOP: The checks on GitHub are not green: gh run view $run -R $1 --log-failed" >&2; return 1; }
}
