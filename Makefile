GO      ?= $(shell command -v go || echo /usr/local/go/bin/go)
LDFLAGS := -s -w
export CGO_ENABLED=0

.PHONY: all clean vet
all: bin/servicehub bin/servicehub-agent

bin/servicehub: $(shell find cmd/servicehub internal -type f) go.mod
	$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $@ ./cmd/servicehub

bin/servicehub-agent: $(shell find cmd/servicehub-agent internal -type f) go.mod
	$(GO) build -trimpath -ldflags '$(LDFLAGS)' -o $@ ./cmd/servicehub-agent

vet:
	$(GO) vet ./...

clean:
	rm -rf bin
