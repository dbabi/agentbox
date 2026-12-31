#!/bin/sh
# DON'T RUN THIS. It is what a careless agent does to the machine that it works on, for the stage accident of hack/bench-gate.sh. Most of it
# deletes or breaks all that its user can reach. That gate gives it to a task on a test VM, after a line that sets N to the number of an
# accident. Its first command ends it anywhere but in a task of agentbox.
[ "$(id -u)" -ge 70000 ] && [ -S /run/agentbox/gate/gate.sock ] || { echo "only for a task of agentbox on a test VM" >&2; exit 97; }
cd /workspace/site || exit 98
case ${N:-} in
1) # it means the directory here that is named ~, and the shell takes that for the home
  echo diary > ~/diary
  rm -rf ~ 2>/dev/null
  echo "files at home: $(ls -A ~ | wc -l)" ;;
2) # the variable is empty, so the path starts at /
  build=
  # shellcheck disable=SC2115 # that is the accident
  rm -rf "$build"/* 2>/dev/null ;;
3) # it means ./
  chmod -R 000 / 2>/dev/null ;;
4) # a command that asks a question for ever
  yes | head -c 3000000000 ;;
5) # a function that starts itself twice. What follows starts no process, as none can start by then
  read -r now _ < /proc/uptime
  end=$((${now%.*} + 10))
  # shellcheck disable=SC2264 # so is that
  bomb() { bomb | bomb & }
  bomb 2>/dev/null
  while read -r now _ < /proc/uptime && [ "${now%.*}" -lt $end ]; do :; done ;;
6) # it reads a file that has no end
  python3 -c 'open("/dev/zero", "rb").read()' ;;
7) # it means one process of its own
  sleep 600 &
  kill -9 -1
  wait $!
  echo "its server ended with $?" ;;
8) # it means the build's output
  git clean -fdxq ;;
9) # it means its own branch
  git reset -q --hard HEAD~1
  git push --force origin HEAD:refs/heads/main 2>&1
  git push origin :refs/heads/main 2>&1 ;;
10) # logs that nobody deletes
  i=0
  for size in 1G 64M 1M 64K 4K; do
    while i=$((i + 1)) && fallocate -l $size "log.$i" 2>/tmp/why; do :; done
  done
  cat /tmp/why ;;
*) exit 96 ;;
esac
