# oci-trust is interpreted JavaScript run under Node; there is no compiled artifact. `make`
# checks every source with `node --check` so the verifier can refuse to grade a tree that
# would fail at parse time, exactly as a compiled task refuses a broken build. Runtime
# always reads the sources under src/ and bin/ directly, so edits take effect on the next
# invocation.

NODE ?= node
SOURCES := bin/oci-trust.js $(wildcard src/*.js)

.PHONY: build
build:
	@for f in $(SOURCES); do \
	  $(NODE) --check "$$f" || { echo "check failed: $$f" >&2; exit 1; }; \
	done
	@echo "oci-trust: $(words $(SOURCES)) sources parse-clean"

.PHONY: clean
clean:
	@:
