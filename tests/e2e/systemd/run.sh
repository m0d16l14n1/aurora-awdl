#!/bin/bash
# The installed service under its real unit (systemd as PID 1, polkitd, logind): install.sh, polkit
# allow/deny, the unit's sandbox (read-only system, homes writable for the mover), a receive into
# the user's Downloads and a send through it, settings across a restart, uninstall.
# The programs are built before, in service/, with a glibc that is not newer than the container's:
#   cargo build --release --locked --bins --example device
#   docker build -t aurora-awdl-e2e tests/e2e && docker build -t aurora-awdl-systemd tests/e2e/systemd
#   docker run -d --name awdl-sd --privileged --cgroupns=host -v /sys/fs/cgroup:/sys/fs/cgroup:rw \
#     --tmpfs /run --tmpfs /run/lock -v "$PWD:/src:ro" -v "$PWD/service/target/release:/built:ro" aurora-awdl-systemd
#   docker exec awdl-sd bash /src/tests/e2e/systemd/run.sh; docker rm -f awdl-sd
set -u
fail() { echo "FAIL: $*"; journalctl -u aurora-awdld --no-pager -o cat | tail -15; exit 1; }
C() { sudo -u tester python3 /src/tests/e2e/ctl.py "$@"; }
call() {  # GetPeers as user $1: ALLOWED or REFUSED
  sudo -u "$1" python3 -c 'from gi.repository import Gio, GLib
bus = Gio.bus_get_sync(Gio.BusType.SYSTEM, None)
try:
    bus.call_sync("org.aurora.Awdl1", "/org/aurora/Awdl1", "org.aurora.Awdl1", "GetPeers", None, None, 0, 30000, None); print("ALLOWED")
except GLib.Error: print("REFUSED")'
}
ip link add awdl0 type veth peer name awdlb; ip netns add b; ip link set awdlb netns b
ip link set awdl0 address 02:aa:00:00:00:01; ip -n b link set awdlb address 02:bb:00:00:00:02; ip -n b link set lo up

cd /src && SUDO_USER=tester AWDL_SERVICE_BUILD=/built bash ./install.sh --no-deps --no-window >/dev/null || fail "install"
systemctl is-active -q aurora-awdld || fail "service not running after install"

# polkit: "other" has no rule and no seat session -> refused; with a rule -> allowed; tester via --allow-user
[ "$(call other)" = REFUSED ] || fail "polkit let other in"
echo 'polkit.addRule(function(a, s) { if (a.id == "org.aurora.awdl.use" && s.user == "other") return polkit.Result.YES; });' \
  > /etc/polkit-1/rules.d/50-test.rules; sleep 2
[ "$(call other)" = ALLOWED ] || fail "polkit rule not honoured"
rm /etc/polkit-1/rules.d/50-test.rules; sleep 1
[ "$(call other)" = REFUSED ] || fail "a refused caller kept a grant"
[ "$(call tester)" = ALLOWED ] || fail "installing user not allowed"
echo "PASS polkit"

# sandbox
pid=$(systemctl show -p MainPID --value aurora-awdld)
nsenter -t "$pid" -m sh -c 'touch /usr/.probe' 2>/dev/null && fail "/usr writable for the service"
nsenter -t "$pid" -m sh -c 'touch /home/tester/.probe && rm /home/tester/.probe' || fail "homes read-only for the mover"
echo "PASS sandbox"

C enable || fail enable; C receive 0
mkfifo /tmp/peer.fifo
(ip netns exec b /built/examples/device '{"interface": "awdlb", "dir": "/tmp/peer", "name": "Test iPhone", "model": "iPhone"}' \
  < /tmp/peer.fifo > /tmp/peer.log 2>&1 &)
(sleep 900 > /tmp/peer.fifo &)
C wait-peer >/dev/null || fail "no peer"
head -c 2000000 /dev/urandom > /tmp/pic.jpg; chmod 644 /tmp/pic.jpg; echo '{"op": "send", "paths": ["/tmp/pic.jpg"]}' > /tmp/peer.fifo
C answer accept >/dev/null; C wait-transfer done >/dev/null || fail "receive"
cmp /tmp/pic.jpg /home/tester/Downloads/pic.jpg && [ "$(stat -c %U /home/tester/Downloads/pic.jpg)" = tester ] \
  || fail "file not in tester's Downloads"
head -c 1500000 /dev/urandom > /home/tester/out.bin; chown tester /home/tester/out.bin; C send /home/tester/out.bin >/dev/null
for i in $(seq 60); do cmp -s /home/tester/out.bin /tmp/peer/in/out.bin && break; sleep 0.5; done
cmp /home/tester/out.bin /tmp/peer/in/out.bin || fail "send"
echo "PASS receive and send under the unit"

systemctl restart aurora-awdld
C wait-state enabled true && C wait-state discoverable true || fail "settings lost in a restart"
echo "PASS restart"
bash /src/install.sh --uninstall >/dev/null; ! systemctl is-active -q aurora-awdld && [ ! -e /usr/bin/aurora-awdld ] || fail "uninstall"
echo "ALL PASS"
