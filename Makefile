.PHONY: build test attacks clean

build:
	mkdir -p bin
	cd raftkv && go build -o ../bin/kvnode.exe ./cmd/kvnode
	go build -o bin/gateway.exe ./cmd/gateway
	go build -o bin/proofgrid-verify.exe ./cmd/proofgrid-verify
	go build -o bin/simulator.exe ./cmd/simulator
	go build -o bin/tools.exe ./cmd/tools

test:
	go vet ./...
	go test -v ./internal/... ./correlator/... ./gateway/... ./verifier/...

attacks:
	go test -v ./tests/attacks/...
