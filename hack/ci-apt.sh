#!/bin/sh
# ci-apt.sh PACKAGE...: installs a CI job's Ubuntu packages.
# apt leaves a mirror that fails, but it stays with one that is only slow. Azure's, the first on the runners' list, has
# taken half an hour for 40 MB (#883). So the first downloads have a time limit. If they reach it, or fail, Azure's
# mirror leaves the list, and apt goes on with the next one from the files it has. Only downloads are cut off, never
# dpkg: it runs last, with no limit.
set -eu
mirrors=${APT_MIRRORS:-/etc/apt/apt-mirrors.txt}

# fetch SECONDS PACKAGE...: downloads the package lists, then the packages, each within SECONDS; 0 is no limit.
fetch() {
  t=$1
  shift
  sudo timeout "$t" apt-get update && sudo timeout "$t" apt-get install -y --download-only "$@"
}

fetch 30 "$@" || {
  echo "ci-apt.sh: the first downloads were slow or failed; going on without Azure's mirror"
  sudo sed -i.bak /azure/d "$mirrors" || : # no such list on this runner: the same mirrors again
  fetch 0 "$@"
}
sudo apt-get install -y "$@"
