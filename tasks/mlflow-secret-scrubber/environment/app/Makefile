GO ?= go
BIN := bin/mlgate
SRC := $(wildcard *.go)

$(BIN): $(SRC) go.mod
	mkdir -p bin
	$(GO) build -o $(BIN) .

.PHONY: clean
clean:
	rm -f $(BIN)
