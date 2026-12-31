# ─────────────────────────────────────────────────────────────────────────────
#  Palamedes (codename OSIA) · Intent-Behaviour Divergence for the endpoint
#
#  File:         Makefile
#  Description:  Developer shortcuts for Linux and macOS (on Windows, use
#                scripts\build.ps1). Every target uses only the Go toolchain.
#  Author:       Rayyan Umair
#  Copyright:    © 2026 Rayyan Umair. All rights reserved.
# ─────────────────────────────────────────────────────────────────────────────

VERSION ?= 0.4.0-m1
COMMIT  := $(shell git rev-parse --short HEAD 2>/dev/null || echo dev)
LDFLAGS := -s -w -X palamedes/internal/version.Version=$(VERSION) -X palamedes/internal/version.Commit=$(COMMIT)

.PHONY: all check fmt vet test race eval demo build windows dist clean

all: check build

check: fmt vet test

fmt:
	@test -z "$$(gofmt -l .)" || (gofmt -l . && echo "run: gofmt -w ." && exit 1)

vet:
	go vet ./...
	GOOS=windows go vet ./...

test:
	go test ./...

race:
	go test -race ./...

eval:
	go run ./cmd/palamedes eval --out eval/results

demo:
	go run ./cmd/palamedes demo

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/palamedes ./cmd/palamedes

windows:
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/palamedes.exe ./cmd/palamedes

dist:
	bash scripts/package.sh $(VERSION) $(COMMIT)

clean:
	rm -rf bin dist
