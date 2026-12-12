#!/bin/sh
# Makes git-archive.tar, the agent's fixture of a real `git archive` (HS-55): its first entry
# is the pax global header git writes with the commit id, then a file whose own name is over
# 100 bytes (ustar cannot split it, so git gives it a pax `x` header), an executable, a
# symlink and a plain file. Dates and names are fixed, so a run
# with the same git makes the same bytes; the fixture is committed, and this is how it was made.
set -eu
out=$(cd "$(dirname "$0")" && pwd)/git-archive.tar
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cd "$tmp"
git init -q -b main repo
cd repo
long=dir/a-file-whose-own-name-is-over-a-hundred-bytes-so-that-ustar-cannot-split-it-and-git-writes-a-pax-x-header.txt
mkdir -p "$(dirname "$long")" bin
printf 'hello\n' > README
printf 'deep\n' > "$long"
printf '#!/bin/sh\necho run\n' > bin/run.sh
chmod 0755 bin/run.sh
ln -s README link
git add -A
GIT_AUTHOR_DATE='2026-12-09T00:00:00Z' GIT_COMMITTER_DATE='2026-12-09T00:00:00Z' \
  git -c user.name=fixture -c user.email=fixture@example.org -c commit.gpgsign=false -c core.hooksPath=/dev/null \
    commit -q -m fixture
git archive --format=tar HEAD > "$out"
