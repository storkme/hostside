#!/bin/sh
# Run by `hostside environment build` as root in /work, under the build's
# profile. What it installs is on the environment's disk.
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y --no-install-recommends sqlite3
