.PHONY: build run dev clean test lint

GO_PACKAGES = ./...
PREFIX ?=

build:
	CGO_ENABLED=1 go build -o server .

run: build
	PREFIX=$(PREFIX) ./server

clean:
	rm -f server

test:
	go test -v ./...

lint:
	golangci-lint run ${GO_PACKAGES} --timeout=5m

