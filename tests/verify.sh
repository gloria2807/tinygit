#!/usr/bin/env bash
# Developer test suite for tinygit. Run: bash verify.sh   (needs python3 and git on PATH)
# Tests are free under the Sprint rules. The fake AWS key is built at runtime so no key-like text sits in the repo.
set -u
SRC="$(cd "$(dirname "$0")/.." && pwd)"
W=$(mktemp -d); pass=0; fail=0; PORT=$((8400 + RANDOM % 400))
cp "$SRC/tinygit.py" "$W/tinygit.py"  # a private copy: the project folder may contain spaces or brackets
PY=python3; python3 -c "" >/dev/null 2>&1 || PY=python  # Windows Git Bash only has `python`
TG="$PY $W/tinygit.py"
ok() { if [ "$2" = "$3" ]; then echo "PASS  $1"; pass=$((pass+1)); else echo "FAIL  $1  (got '$2', want '$3')"; fail=$((fail+1)); fi; }
echo "git $(git --version | cut -d' ' -f3), python $($PY -V | cut -d' ' -f2)"
export GIT_AUTHOR_NAME=Test GIT_AUTHOR_EMAIL=t@e.com GIT_COMMITTER_NAME=Test GIT_COMMITTER_EMAIL=t@e.com
files() { mkdir -p src/lib; echo hi > README.md; echo 'x=1' > src/main.py; echo a > src/lib/a.txt
          printf '#!/bin/sh\n' > run.sh; chmod +x run.sh; printf 'z' > "with space.txt"; printf '\0\1bin' > b.bin; }
tg() { (cd "$1" && shift && $TG "$@"); }

for FMT in sha1 sha256; do
  M=$W/m_$FMT; R=$W/r_$FMT; mkdir $M $R; FLAG=""; GFLAG=""
  [ $FMT = sha256 ] && FLAG="--sha256" && GFLAG="--object-format=sha256"
  export GIT_AUTHOR_DATE="1700000000 +0000" GIT_COMMITTER_DATE="1700000000 +0000"
  (cd $M && files && $TG init $FLAG >/dev/null && $TG commit -m one >/dev/null)
  (cd $R && files && git init -q -b main $GFLAG && git add -A && git commit -q -m one)
  export GIT_AUTHOR_DATE="1700000500 +0000" GIT_COMMITTER_DATE="1700000500 +0000"
  (cd $M && echo more >> README.md && ln -s README.md link && rm src/lib/a.txt && $TG commit -m two >/dev/null)
  (cd $R && echo more >> README.md && ln -s README.md link && rm src/lib/a.txt && git add -A && git commit -q -m two)
  ok "[$FMT] commit ids match real git byte for byte" "$(cat $M/.git/refs/heads/main)" "$(git -C $R rev-parse HEAD)"
  ok "[$FMT] git fsck --strict passes" "$(cd $M && git fsck --strict >/dev/null 2>&1; echo $?)" "0"
  ok "[$FMT] git log reads tinygit history" "$(git -C $M log --oneline | wc -l | tr -d ' ')" "2"
  (cd $M && git gc -q --aggressive 2>/dev/null)
  ok "[$FMT] gc moved every object into a pack" "$(find $M/.git/objects -type f -path '*/??/*' | wc -l | tr -d ' ')" "0"
  ok "[$FMT] tinygit reads the packed repo (log)" "$(tg $M log | grep -c '^commit')" "2"
  ok "[$FMT] tinygit diff works on packed objects" "$(tg $M diff HEAD~1 HEAD | grep -c '^[AMD] ')" "$(git -C $M diff --name-only HEAD~1 HEAD | wc -l | tr -d ' ')"
done

# real git clones from tinygit over HTTP (loose repo, then packed repo)
for FMT in sha1; do
  M=$W/m_$FMT; (cd $M && $TG serve $PORT >/dev/null 2>&1 & echo $! > $W/pid); sleep 1.5
  git clone -q http://127.0.0.1:$PORT $W/clone 2>/dev/null; kill "$(cat $W/pid)" 2>/dev/null
  ok "[$FMT] real git clones the packed repo from tinygit serve" "$(git -C $W/clone rev-parse HEAD 2>/dev/null)" "$(git -C $W/r_$FMT rev-parse HEAD)"
  ok "[$FMT] cloned tree is identical" "$(git -C $W/clone ls-tree -r HEAD | md5sum)" "$(git -C $W/r_$FMT ls-tree -r HEAD | md5sum)"
done

# merges, annotated tags and packed refs made by real git
G=$W/real; mkdir $G; cd $G; git init -q -b main; echo base > f; git add f; git commit -q -m base
git checkout -q -b feature; echo feat > g; git add g; git commit -q -m feat
git checkout -q main; echo main2 > h; git add h; git commit -q -m main2
git merge -q --no-edit feature; git tag -a v1 -m "release" ; git gc -q 2>/dev/null
ok "merge history: same commits as git rev-list" "$(cd $G && $TG log | grep '^commit' | awk '{print $2}' | sort | md5sum)" "$(git rev-list HEAD | sort | md5sum)"
ok "log shows the merge commit" "$(cd $G && $TG log | grep -c '^Merge:')" "1"
ok "annotated tags and packed-refs do not break audit" "$(cd $G && $TG audit >/dev/null 2>&1; echo $?)" "0"

# secret defence
L=$W/leak; mkdir $L; cd $L; $TG init >/dev/null
echo 'print(1)' > app.py; $TG commit -m init >/dev/null
KEY="AKIA$(echo IOSFODNN7EXAMPLE)"; echo "aws = \"$KEY\"" > cfg.py
ok "commit refuses a file containing a secret" "$($TG commit -m leak >/dev/null 2>&1; echo $?)" "1"
$TG commit --force -m leak >/dev/null; rm cfg.py; $TG commit -m removed >/dev/null
ok "audit finds a key deleted from the latest commit" "$($TG audit | grep -c 'AWS access key')" "1"
ok "audit exits non-zero for CI" "$($TG audit >/dev/null; echo $?)" "1"
ok "serve refuses a repo with secrets" "$($TG serve $((PORT+1)) >/dev/null 2>&1; echo $?)" "1"
echo "x = \"$KEY\"  # tinygit:ignore" > ok.py
ok "tinygit:ignore suppresses a known false positive" "$($TG audit | grep -c 'ok.py')" "0"

# bad input never crashes
B=$W/bad; mkdir $B; cd $B
ok "no repository: clean error" "$($TG log 2>&1 | grep -c 'not a repository')" "1"
$TG init >/dev/null
ok "empty repo: clean error" "$($TG log 2>&1 | grep -c 'no commits yet')" "1"
ok "empty message refused" "$($TG commit -m '' 2>&1 | grep -c usage)" "1"
echo hi > a.txt; $TG commit -m first >/dev/null
ok "nothing to commit is reported" "$($TG commit -m again 2>&1 | grep -c 'nothing to commit')" "1"
ok "unknown revision is reported" "$($TG diff nope 2>&1 | grep -c 'bad revision')" "1"
ok "HEAD~9 past the first commit is reported" "$($TG diff HEAD~9 2>&1 | grep -c 'past the first')" "1"
printf '\0\1' > b.bin; $TG commit -m bin >/dev/null; printf '\0\2' > b.bin
ok "binary files are not dumped" "$($TG diff | grep -c 'binary file differs')" "1"
echo garbage > "$(find .git/objects -type f | head -1)"
ok "corrupt object: no traceback" "$($TG log 2>&1 | grep -c Traceback)" "0"
echo; echo "$pass passed, $fail failed"; rm -rf "$W"; [ $fail -eq 0 ]
