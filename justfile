
run-server:
    go run ./cmd/proxy -addr :8053 -config example.json

# A valid update
run-nsupdate1:
    #!/bin/sh
    nsupdate -l -p 8053 -y hmac-sha256:key1:YXNkZmFzZGYK <<EOF
    zone example.com
    update delete foo.example.com
    update add foo.example.com 300 A 10.0.0.1
    show
    send
    answer
    EOF

# This is an invalid update
run-nsupdate2:
    #!/bin/sh
    nsupdate -l -p 8053 -y hmac-sha256:key2:YXNkZgo= <<EOF
    zone example.com
    update delete foo.example.com
    update add foo.example.com 300 A 10.0.0.1
    show
    send
    answer
    EOF

build:
    CGO_ENABLED=0 go build -o ddns-gateway ./cmd/ddns-gateway

build-portable: build
    #!/bin/sh
    rm -rf _build_portable
    rm -f ddns-gateway.raw

    out=_build_portable

    # Files
    install -D -m 755 ddns-gateway \
        $out/usr/bin/ddns-gateway
    install -D -m 644 contrib/portable/os-release \
        $out/usr/lib/os-release
    install -D -m 644 contrib/portable/ddns-gateway.service \
        $out/etc/systemd/system/ddns-gateway.service
    install -D -m 644 contrib/portable/ddns-gateway.socket \
        $out/etc/systemd/system/ddns-gateway.socket

    # Required mountpoints
    install -d $out/proc
    install -d $out/sys
    install -d $out/dev
    install -d $out/run
    install -d $out/tmp
    install -d $out/etc
    install -d $out/var/tmp
    touch $out/etc/resolv.conf
    touch $out/etc/machine-id

    mksquashfs $out ddns-gateway.raw -all-root -repro
