PROJECT_NAME := Pulumi Policy Go SDK
include ../../build/common.mk

ensure::
	go mod download

build::
	go build ./...

lint::
	go vet ./...
	@unformatted="$$(gofmt -l .)"; if [ -n "$$unformatted" ]; then echo "gofmt required:"; echo "$$unformatted"; exit 1; fi

test_fast::
	go test -race -count=1 -cover ./...

test_all:: test_fast
