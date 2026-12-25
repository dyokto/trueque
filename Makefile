.PHONY: build test fuzz lint vuln format clean

BINARY_NAME=trueque

build:
	CGO_ENABLED=0 go build -o $(BINARY_NAME) .

test:
	go test -race -cover ./...

# Runs each fuzz target for FUZZTIME (default 30s).
FUZZTIME ?= 30s
fuzz:
	go test ./internal/exchange -run '^$$' -fuzz '^FuzzParse$$' -fuzztime $(FUZZTIME)
	go test ./internal/jwt -run '^$$' -fuzz '^FuzzVerify$$' -fuzztime $(FUZZTIME)
	go test ./internal/jwt -run '^$$' -fuzz '^FuzzParseJWKS$$' -fuzztime $(FUZZTIME)
	go test ./internal/server -run '^$$' -fuzz '^FuzzToken$$' -fuzztime $(FUZZTIME)

lint:
	test -z "$$(gofmt -l .)"
	go vet ./...
	golangci-lint run ./...

vuln:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

format:
	go fmt ./...
	go mod tidy

clean:
	go clean
	rm -f $(BINARY_NAME)
