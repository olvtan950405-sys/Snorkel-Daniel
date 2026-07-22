# deploygate is interpreted PHP; there is no compiled artifact. `make` lints every source
# with `php -l` so the verifier can refuse to grade a tree that would fatal at parse time,
# exactly as a compiled task refuses a broken build. Runtime always reads the sources
# under src/ and bin/ directly, so edits take effect on the next invocation.

PHP ?= php
SOURCES := bin/deploygate.php $(wildcard src/*.php)

.PHONY: build
build:
	@for f in $(SOURCES); do \
	  $(PHP) -l "$$f" >/dev/null || { echo "lint failed: $$f" >&2; exit 1; }; \
	done
	@echo "deploygate: $(words $(SOURCES)) sources lint-clean"

.PHONY: clean
clean:
	@:
