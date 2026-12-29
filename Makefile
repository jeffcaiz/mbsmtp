CC ?= cc
CFLAGS ?= -O2
CPPFLAGS ?=
LDFLAGS ?=
LDLIBS ?= -lmbedtls -lmbedx509 -lmbedcrypto
PREFIX ?= /usr/local
BINDIR ?= $(PREFIX)/bin

all: mbsmtp

mbsmtp: mbsmtp.c
	$(CC) $(CPPFLAGS) $(CFLAGS) -std=c11 -Wall -Wextra -o $@ $< $(LDFLAGS) $(LDLIBS)

clean:
	rm -f mbsmtp

install: mbsmtp
	install -Dm755 mbsmtp $(DESTDIR)$(BINDIR)/mbsmtp

.PHONY: all clean install
