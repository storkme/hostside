#!/bin/bash
# PID 1 of the builder guest: Canonical's minimal image is its root, read-only; /tmp/kit holds what the host gave.
# The same on Linux (image/build-in-vm.sh) and on a Mac (image/mac/build-image.sh).
# Makes /dev/vdb into the guest image by the steps of image/Dockerfile.
set -euo pipefail
kit=/tmp/kit; r=/mnt
end() { sync; echo b > /proc/sysrq-trigger; sleep 5; }
trap 'echo "image: FAILED (line $LINENO)"; sleep 1; end' ERR EXIT
export PATH=/usr/sbin:/usr/bin:/sbin:/bin HOME=/tmp LANG=C.UTF-8
mount -t proc p /proc; mount -t sysfs s /sys; mount -t tmpfs r /run
echo 1 > /proc/sys/kernel/sysrq
ip link set lo up
echo "image: builder $(uname -r) $(date -u +%FT%TZ), $(nproc) CPUs"
. $kit/vars    # WITHOUT, BASE
mke2fs -q -L "${WITHOUT:+without-$WITHOUT}" -t ext4 -F -b 4096 /dev/vdb
mount -o discard /dev/vdb $r
tar -xzf "$kit/$BASE" --numeric-owner -C $r
mount --bind /dev $r/dev; mkdir -p $r/dev/pts; mount -t devpts p $r/dev/pts; ln -sfn /proc/self/fd /dev/fd
mount -t proc p $r/proc; mount -t sysfs -o ro s $r/sys
# What a build leaves behind stays off the image's disk.
for d in tmp run var/cache/apt var/lib/apt/lists; do mkdir -p $r/$d; mount -t tmpfs t $r/$d; done
chmod 1777 $r/tmp; mkdir -p $r/var/cache/apt/archives/partial $r/var/lib/apt/lists/partial
# apt's first run: https from the start (the bridge speaks nothing else), by the builder's certificates, for the base has none.
# The packages are checked by Ubuntu's own signatures, as on any Ubuntu.
sed -i 's|^URIs: http://|URIs: https://|' $r/etc/apt/sources.list.d/ubuntu.sources
cp /etc/ssl/certs/ca-certificates.crt $r/tmp/ca.crt
printf 'Acquire::https::CAInfo "/tmp/ca.crt";\nAPT::Sandbox::User "root";\n' > $r/tmp/apt.conf
# As Docker's own ubuntu:24.04 has them: a package's install starts no service, and apt keeps no archives.
printf '#!/bin/sh\nexit 101\n' > $r/usr/sbin/policy-rc.d; chmod 755 $r/usr/sbin/policy-rc.d
printf 'DPkg::Post-Invoke { "rm -f /var/cache/apt/archives/*.deb || true"; };\nDir::Cache::pkgcache "";\nDir::Cache::srcpkgcache "";\n' > $r/etc/apt/apt.conf.d/docker-clean
printf 'force-unsafe-io\n' > $r/etc/dpkg/dpkg.cfg.d/docker-apt-speedup
# Once a minute, if a step's bytes moved (more than what failing retries make): a long quiet download is told from a dead line.
moved() { echo $(($(cat /sys/class/net/lo/statistics/rx_bytes) + 512 * $(awk '{ print $7 }' /sys/block/vdb/stat))); }
(a=$(moved); while sleep 60; do b=$(moved); [ $((b - a)) -lt 262144 ] || echo "image: at work, $(((b - a) >> 20)) MiB moved in a minute"; a=$b; done) & beat=$!
# A pipe, not the console: a program that finds a terminal may start a pager and wait for a key.
$kit/guest_net python3 -I $kit/recipe.py $kit $r 2>&1 | cat
kill $beat
printf '127.0.0.1 localhost\n127.0.1.1 sandbox\n::1 localhost ip6-localhost ip6-loopback\n' > $r/etc/hosts; chmod 0644 $r/etc/hosts
rm -f $r/etc/resolv.conf; : > $r/etc/resolv.conf
for d in tmp run var/cache/apt var/lib/apt/lists dev/pts dev proc sys; do umount -l $r/$d; done
echo "image: $(find $r -xdev | wc -l) entries, $(du -shx $r | cut -f1)"
trim=0; fstrim $r 2>/dev/null || trim=$?
umount $r; e2fsck -fn /dev/vdb
# Firecracker's disk takes no discard. So what the steps wrote and then deleted is overwritten with zeros there, and the host
# makes holes of them; a free block that was never written is a hole already, and is only read.
[ "$trim" = 0 ] || python3 -I - <<'EOF'
import re, subprocess
groups = subprocess.run(["dumpe2fs", "/dev/vdb"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, text=True).stdout
step, cleared = 256, 0      # blocks of 4 KiB
with open("/dev/vdb", "r+b", buffering=0) as disk:
    for line in re.findall(r"^  Free blocks: (.+)$", groups, re.M):
        for first, last in re.findall(r"(\d+)(?:-(\d+))?", line):
            for at in range(int(first), int(last or first) + 1, step):
                size = 4096 * min(step, int(last or first) + 1 - at)
                disk.seek(4096 * at)
                if disk.read(size) != bytes(size):
                    disk.seek(4096 * at); disk.write(bytes(size)); cleared += size
print(f"image: {cleared >> 20} MiB of free blocks cleared")
EOF
sync; trap - ERR EXIT
echo "image: done"
sleep 0.5; end
