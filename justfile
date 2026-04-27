
run-server:
    go run ./cmd/proxy -addr :8053 -config example.json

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

