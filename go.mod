module github.com/fabrianivan/qrypton-gateway

go 1.22

require github.com/code-alchemica/qrypton/bindings/go v0.0.0

// The Go binding links against libqrypton_ffi through paths relative to the qrypton
// source tree, so it is consumed from the pinned submodule (see `make native`).
replace github.com/code-alchemica/qrypton/bindings/go => ./third_party/qrypton/bindings/go
