QRYPTON := third_party/qrypton
NATIVE  := $(QRYPTON)/target/release
GO      ?= go
CARGO   ?= cargo
# Extra cargo flags, for example CARGO_FLAGS=--offline
CARGO_FLAGS ?=
BIN     := bin/qgw

.PHONY: all native build vet test e2e demo postman clean

all: build

$(QRYPTON)/Cargo.toml:
	git submodule update --init --recursive

# Builds libqrypton_ffi from the pinned qrypton submodule, as a shared library only.
#
# qrypton-ffi normally also produces a static library. A Rust static library built
# with LTO carries LLVM bitcode, and the Go toolchain (seen with Go 1.27) inspects
# every library below a -L directory inside the module and refuses to link when it
# finds one. The Go binding links the shared library, so that is all we build, and
# any static library left over from another build is removed.
native: $(QRYPTON)/Cargo.toml
	cd $(QRYPTON) && $(CARGO) rustc --release --locked $(CARGO_FLAGS) -p qrypton-ffi --lib --crate-type cdylib
	rm -f $(NATIVE)/libqrypton_ffi.a $(NATIVE)/deps/libqrypton_ffi.a

build: native
	$(GO) build -o $(BIN) ./cmd/qgw

vet: native
	$(GO) vet ./...

test: vet
	$(GO) test -race -count=1 ./...

# Starts a throwaway stack (echo upstream, gateway, tunnels), exercises it with the
# CLI, curl and - when the postman CLI is installed - the Postman collection.
e2e: build
	scripts/demo.sh e2e

# Starts the stack from ./demo and keeps it running until Ctrl-C.
demo: build
	scripts/demo.sh up

# Runs the Postman collection against a stack started with `make demo`.
postman:
	postman collection run postman/qrypton-gateway.postman_collection.json

clean:
	rm -rf bin demo
