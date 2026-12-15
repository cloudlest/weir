#!/bin/sh
export PATH=/bin

/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t cgroup2 none /sys/fs/cgroup

expect_fail() {
    if "$@"; then
        exit 1
    fi
}

setup_guest() {
    ip link set lo up
    ip addr add 192.0.2.1/32 dev lo
    mkdir -p /srv /opt /var/lib/weir /run/weir

    dd if=/dev/zero of=/srv/data bs=1024 count=128
    echo ready >/srv/health
    echo 'nameserver 192.0.2.53' >/etc/resolv.conf

    cp /bin/busybox /opt/wget
    cp /bin/busybox /opt/httpd
    /opt/httpd -p 8900 -h /srv
    /opt/httpd -p 7010 -h /srv
}

start_daemon() {
    weir-daemon >/tmp/events &
    daemon=$!

    for _ in $(seq 1 60); do
        if [ -S /run/weir/control.sock ]; then
            return 0
        fi
        kill -0 "$daemon"
        sleep 0.1
    done
    exit 1
}

verify_initial_flows() {
    weir status --json | grep '"backend":"ebpf","enforcing":true'
    /opt/wget -q -O - http://127.0.0.1:8900/health | grep ready
    /opt/wget -q -O - 'http://[::1]:8900/health' | grep ready
    sleep 1.2

    weir flows --app /opt/httpd --json | grep '"inbound":true'
    weir flows --app /opt/wget --json | grep '"inbound":false'
    weir hash /opt/wget --json | grep "$(sha256sum /opt/wget | cut -d' ' -f1)"
}

verify_rules_and_reload() {
    expect_fail weir rules block /absent
    echo 'nameserver 192.0.2.54' >/etc/resolv.conf

    cp /bin/busybox /opt/old
    weir rules block /opt/old
    mv /opt/old /opt/uninstalled

    weir rules block /opt/wget --direction out
    expect_fail /opt/wget -O - http://127.0.0.1:8900/health
    expect_fail /opt/wget -O - 'http://[::1]:8900/health'

    cp /bin/busybox /opt/updated
    mv /opt/updated /opt/wget
    sleep 6

    expect_fail /opt/wget -O - http://127.0.0.1:8900/health
    if weir rules --json | grep /opt/old; then
        exit 1
    fi

    weir alerts --type dns_change --json | grep 'configuration changed'
    weir alerts --type policy --json | grep 'missing executable'

    weir rules allow /opt/wget --direction out
    /opt/wget -q -O - http://127.0.0.1:8900/health | grep ready

    weir rules block /opt/httpd --direction in
    expect_fail timeout 2 /opt/wget -O - http://127.0.0.1:8900/health
    weir rules allow /opt/httpd --direction in
}

verify_modes_and_management() {
    weir firewall mode ask
    expect_fail /bin/wget -O - http://127.0.0.1:8900/health
    /opt/wget -q -O - http://127.0.0.1:8900/health | grep ready
    sleep 1.1
    weir alerts --type ask --json | grep /bin/busybox

    (sleep 1; printf 'GET /health HTTP/1.0\r\n\r\n') | nc -p 22 -w 5 127.0.0.1 7010 >/tmp/management &
    control=$!
    sleep 0.2

    weir firewall mode lockdown
    wait "$control"
    grep ready /tmp/management
    expect_fail /opt/wget -O - http://127.0.0.1:8900/health

    weir firewall mode allow
}

verify_quotas_and_limits() {
    weir quotas add --app /opt/wget --size 10KB --direction in --action cutoff
    /opt/wget -q -O /dev/null http://192.0.2.1:8900/data
    sleep 1.2

    weir quotas --json | grep '"stage":"reached"'
    expect_fail timeout 2 /opt/wget -O - http://192.0.2.1:8900/health
    /opt/wget -q -O - http://127.0.0.1:8900/health | grep ready
    weir quotas remove 1

    weir limits set --app /opt/wget --down 0.1 --burst-ms 100
    expect_fail timeout 2 /opt/wget -q -O /dev/null http://127.0.0.1:8900/data
    sleep 1.2

    weir alerts --type rate --json | grep /opt/wget
    weir limits remove --app /opt/wget
}

verify() {
    set -ex

    setup_guest
    start_daemon
    verify_initial_flows
    verify_rules_and_reload
    verify_modes_and_management
    verify_quotas_and_limits

    weir status --json | grep '"dropped_events":0'
    grep '"app":"/opt/wget","kind":"blocked"' /tmp/events
    grep '"app":"/opt/httpd","kind":"blocked"' /tmp/events

    kill "$daemon"
    wait "$daemon"
    /opt/wget -q -O - http://127.0.0.1:8900/health | grep ready
    echo WEIR_GUEST_PASS
}

(verify)
cat /tmp/events
poweroff -f
