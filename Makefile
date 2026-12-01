GOARCH_LINUX ?= $(shell go env GOARCH)

.PHONY: test vet bench-transport stats

test:
	go test -race ./...

vet:
	go vet ./...

# Measures tunnel transports under shaped loopback (tools/transportbench). Needs
# Docker; runs a privileged throwaway container because tc netem changes
# the container's network.
bench-transport:
	GOOS=linux GOARCH=$(GOARCH_LINUX) CGO_ENABLED=0 go build -o bin/transportbench ./tools/transportbench
	docker run --rm --privileged \
		-v $(CURDIR)/bin:/bench:ro \
		-v $(CURDIR)/tools/transportbench/run.sh:/run.sh:ro \
		alpine sh /run.sh

# Release download counts from the GitHub API. install.sh fetches SHA256SUMS on
# every run, so that column approximates script installs; `go install` is not
# counted anywhere.
stats:
	@curl -fsSL https://api.github.com/repos/avinash-1707/domicile/releases | jq -r '\
		(["release", "installs", "binaries"] | @tsv), \
		(.[] | [.tag_name, \
			([.assets[] | select(.name == "SHA256SUMS") | .download_count] | add // 0), \
			([.assets[] | select(.name != "SHA256SUMS") | .download_count] | add // 0)] | @tsv), \
		(["total", \
			([.[].assets[] | select(.name == "SHA256SUMS") | .download_count] | add // 0), \
			([.[].assets[] | select(.name != "SHA256SUMS") | .download_count] | add // 0)] | @tsv)' \
		| column -t
