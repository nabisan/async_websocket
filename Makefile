TMP := $(shell mktemp -d)
IMAGE := crossbario/autobahn-testsuite

check:
	cargo fmt --check
	cargo clippy --all-targets --all-features -- -D warnings
	cargo test --all-features
	RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features

bench:
	cargo bench --bench ws

autobahn:
	cargo build -q --release --examples
	docker run -d --rm --name ws-autobahn -v $(TMP):/reports -v $(CURDIR)/autobahn:/config \
	  -p 9001:9001 $(IMAGE) wstest -m fuzzingserver -s /config/fuzzingserver.json >/dev/null
	sleep 4
	target/release/examples/autobahn 127.0.0.1:9001 2>/dev/null; rc=$$?; \
	  docker rm -f ws-autobahn >/dev/null; exit $$rc
	target/release/examples/echo_server 0.0.0.0:9002 2>/dev/null & pid=$$!; sleep 1; \
	  docker run --rm -v $(TMP):/reports -v $(CURDIR)/autobahn:/config $(IMAGE) \
	    wstest -m fuzzingclient -s /config/fuzzingclient.json >/dev/null; \
	  rc=$$?; kill $$pid; exit $$rc
	@echo client; python3 autobahn/summary.py $(TMP)/clients/index.json
	@echo server; python3 autobahn/summary.py $(TMP)/servers/index.json
	@echo reports in $(TMP)

smoke:
	cargo run -q --example deribit

.PHONY: check bench autobahn smoke
