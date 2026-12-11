.PHONY: all proto test test-fast test-short build vet lint loadtest mutate mutate-diff

all: vet lint test build

proto:
	protoc --go_out=. --go_opt=module=github.com/towerops-app/towerops-agent proto/agent.proto

test:
	# Match CI's Go-default suite timeout; normal race runs exceed one minute.
	go test -race -v -count=1 ./...

test-fast:
	go test -count=1 -timeout 60s ./...

test-short:
	go test -count=1 -timeout 30s -short ./...

loadtest:
	TOWEROPS_LOADTEST=1 go test -count=1 -timeout 30m -run '^TestLoadTestScenarios$$' -v .

# Needs gremlins: go install github.com/go-gremlins/gremlins/cmd/gremlins@v0.8.0
# A full run takes over an hour; mutate-diff mutates only lines changed from main.
mutate:
	gremlins unleash .

mutate-diff:
	gremlins unleash --diff main .

RELEASE_PUBLIC_KEY ?=

build:
	go build -ldflags "-X main.releasePublicKey=$(RELEASE_PUBLIC_KEY)" -o towerops-agent .

vet:
	go vet ./...

lint:
	golangci-lint run

