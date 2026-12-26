# meterseal build.
#
# Requires Mbed TLS 3.6 with its default configuration: the PSA Crypto core and
# MBEDTLS_LMS_C are both on in it.

CC      ?= cc
CFLAGS  ?= -Os -g -std=c11 -Wall -Wextra -Wpedantic
CPPFLAGS += -Iinclude
LDLIBS  += -lmbedtls -lmbedx509 -lmbedcrypto

BIN     := meterseal
SRCS    := $(wildcard src/*.c)
OBJS    := $(SRCS:.c=.o)

.PHONY: all clean check

all: $(BIN)

$(BIN): $(OBJS)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)

src/%.o: src/%.c $(wildcard include/*.h)
	$(CC) $(CFLAGS) $(CPPFLAGS) -c -o $@ $<

check: $(BIN)
	./$(BIN) etc/meterseal.conf

clean:
	rm -f $(BIN) $(OBJS)
