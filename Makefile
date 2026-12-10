CARGO ?= $(shell command -v cargo 2>/dev/null || echo $(HOME)/.cargo/bin/cargo)

.PHONY: build test demo clean

build:
	$(CARGO) build --release

test:
	$(CARGO) test --release

demo: build
	./target/release/rtokenization --demo

clean:
	$(CARGO) clean
