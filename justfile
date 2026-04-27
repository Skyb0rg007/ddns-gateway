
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
    nsupdate -l -p 8053 -y hmac-sha256:key2:YXNkZmFzZGYK <<EOF
    zone example.com
    update delete foo.example.com
    update add foo.example.com 300 A 10.0.0.1
    show
    send
    answer
    EOF

