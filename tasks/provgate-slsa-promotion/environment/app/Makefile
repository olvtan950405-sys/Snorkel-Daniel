GO ?= go
BIN := bin/provgate
SRC := $(wildcard *.go)

$(BIN): $(SRC) go.mod
	mkdir -p bin
	$(GO) build -o $(BIN) .

.PHONY: clean
clean:
	rm -f $(BIN)
