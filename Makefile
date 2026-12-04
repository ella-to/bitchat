.PHONY: test cross cli aar xcframework fuzz

test:
	go vet ./...
	go test -race ./...

fuzz:
	go test ./protocol -run '^$$' -fuzz FuzzDecode -fuzztime 60s

cli:
	go build -o bin/bitchat ./cmd/bitchat

# Pure-Go targets build without cgo; darwin uses cgo for CoreBluetooth.
cross:
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -o /dev/null ./...
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -o /dev/null ./...
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -o /dev/null ./...
	CGO_ENABLED=0 GOOS=windows GOARCH=arm64 go build -o /dev/null ./...
	CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -o /dev/null ./...
	go build -o /dev/null ./...

# Requires gomobile + gobind on PATH and golang.org/x/mobile/bind in go.mod.
aar:
	gomobile bind -target=android -androidapi 26 -o bin/bitchat.aar ./mobile

xcframework:
	gomobile bind -target=ios,iossimulator,macos -o bin/Bitchat.xcframework ./mobile
