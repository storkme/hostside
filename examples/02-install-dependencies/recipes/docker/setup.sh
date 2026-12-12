#!/bin/sh
# Run by `hostside environment build` as root in /work, under the build's
# profile. What it installs is on the environment's disk.
set -eu
export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y docker.io docker-compose-v2
install -m 0755 /work/.recipe/start-docker /usr/local/bin/start-docker
mkdir -p /work/docker-data
