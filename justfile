
run-server:
    go run ./cmd/ddns-gateway -addr :8053 -config example.json

run-nsupdate:
    #!/bin/sh
    # lease 3600 420
    nsupdate -l -p 8053 -y hmac-sha256:foo:$(echo -n asdfasdfasdf | base64) <<EOF
    debug
    zone example.com
    update delete foo.example.com 0 IN AAAA fd00::1
    update delete foo.example.com IN AAAA fd00::1
    update delete foo.example.com 0 IN TXT
    update delete foo.example.com 0 IN TXT ""
    update delete foo.example.com 0 IN
    update add foo.example.com 3600 IN AAAA fd00::1
    send
    EOF
    # update add foo.example.com 3600 IN EUI48 ff-ff-ff-ff-ff-ff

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
