CC ?= cc
CFLAGS ?= -std=c11 -O2 -Wall -D_POSIX_C_SOURCE=200809L
SRC := src/main.c src/manifest.c src/semver.c src/runcmd.c src/jsonout.c

bin/fwverify: $(SRC) src/fwverify.h
	mkdir -p bin
	$(CC) $(CFLAGS) -o bin/fwverify $(SRC)

.PHONY: clean
clean:
	rm -f bin/fwverify
