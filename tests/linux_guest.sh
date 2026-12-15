#!/bin/sh
export PATH=/bin
/bin/busybox --install -s /bin
mount -t proc proc /proc
mount -t sysfs sysfs /sys
mount -t devtmpfs devtmpfs /dev
mount -t cgroup2 none /sys/fs/cgroup

verify() {
    set -ex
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
    weir-daemon >/tmp/events &
    daemon=$!
    for i in $(seq 1 60); do
        [ -S /run/weir/control.sock ] && break
        kill -0 "$daemon"
        sleep 0.1
    done
    weir status --json | grep '"backend":"ebpf","enforcing":true'
    /opt/wget -q -O - http://127.0.0.1:8900/health | grep ready
    /opt/wget -q -O - 'http://[::1]:8900/health' | grep ready
    sleep 1.2
    weir flows --app /opt/httpd --json | grep '"inbound":true'
    weir flows --app /opt/wget --json | grep '"inbound":false'
    weir hash /opt/wget --json | grep "$(sha256sum /opt/wget | cut -d' ' -f1)"
    if weir rules block /absent; then exit 1; fi
    echo 'nameserver 192.0.2.54' >/etc/resolv.conf
    cp /bin/busybox /opt/old
    weir rules block /opt/old
    mv /opt/old /opt/uninstalled
    weir rules block /opt/wget --direction out
    if /opt/wget -O - http://127.0.0.1:8900/health; then exit 1; fi
    if /opt/wget -O - 'http://[::1]:8900/health'; then exit 1; fi
    cp /bin/busybox /opt/updated
    mv /opt/updated /opt/wget
    sleep 6
    if /opt/wget -O - http://127.0.0.1:8900/health; then exit 1; fi
    if weir rules --json | grep /opt/old; then exit 1; fi
    weir alerts --type dns_change --json | grep 'configuration changed'
    weir alerts --type policy --json | grep 'missing executable'
    weir rules allow /opt/wget --direction out
    /opt/wget -q -O - http://127.0.0.1:8900/health | grep ready
    weir rules block /opt/httpd --direction in
    if timeout 2 /opt/wget -O - http://127.0.0.1:8900/health; then exit 1; fi
    weir rules allow /opt/httpd --direction in
    weir firewall mode ask
    if /bin/wget -O - http://127.0.0.1:8900/health; then exit 1; fi
    /opt/wget -q -O - http://127.0.0.1:8900/health | grep ready
    sleep 1.1
    weir alerts --type ask --json | grep /bin/busybox
    (sleep 1; printf 'GET /health HTTP/1.0\r\n\r\n') | nc -p 22 -w 5 127.0.0.1 7010 >/tmp/management &
    control=$!
    sleep 0.2
    weir firewall mode lockdown
    wait "$control"
    grep ready /tmp/management
    if /opt/wget -O - http://127.0.0.1:8900/health; then exit 1; fi
    weir firewall mode allow
    weir quotas add --app /opt/wget --size 10KB --direction in --action cutoff
    /opt/wget -q -O /dev/null http://192.0.2.1:8900/data
    sleep 1.2
    weir quotas --json | grep '"stage":"reached"'
    if timeout 2 /opt/wget -O - http://192.0.2.1:8900/health; then exit 1; fi
    /opt/wget -q -O - http://127.0.0.1:8900/health | grep ready
    weir quotas remove 1
    weir limits set --app /opt/wget --down 0.1 --burst-ms 100
    if timeout 2 /opt/wget -q -O /dev/null http://127.0.0.1:8900/data; then exit 1; fi
    sleep 1.2
    weir alerts --type rate --json | grep /opt/wget
    weir limits remove --app /opt/wget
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
