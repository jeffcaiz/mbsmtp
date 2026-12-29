CC ?= cc
CFLAGS ?= -O2
CPPFLAGS ?=
LDFLAGS ?=
LDLIBS ?= -lmbedtls -lmbedx509 -lmbedcrypto
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin

all: mbsmtp

SOURCES := $(wildcard src/*.c)

mbsmtp: $(SOURCES) src/mbsmtp.h
	$(CC) $(CPPFLAGS) $(CFLAGS) -std=c11 -Wall -Wextra -o $@ $(SOURCES) $(LDFLAGS) $(LDLIBS)

clean:
	rm -f mbsmtp

install: mbsmtp
	install -Dm755 mbsmtp $(DESTDIR)$(BINDIR)/mbsmtp

.PHONY: all clean install

# Isolate system and user configuration from the developer's machine.
test test-asan test-ubsan:
	@set -eu; dir=$$(mktemp -d); trap 'rm -rf "$$dir"' EXIT; \
	$(CC) $(CPPFLAGS) $(CFLAGS) -std=c11 -Wall -Wextra -Werror $(SANITIZE) \
	    -DSYSTEM_CONFIG_FILE="\"$$dir/system\"" -o "$$dir/mbsmtp" \
	    $(SOURCES) $(LDFLAGS) $(LDLIBS); \
	HOME="$$dir" python3 tests/regression.py "$$dir/mbsmtp"

test-asan: SANITIZE = -g -O1 -fno-omit-frame-pointer -fsanitize=address -no-pie
test-ubsan: SANITIZE = -g -O1 -fsanitize=undefined -fno-sanitize-recover=all
.PHONY: test test-asan test-ubsan
