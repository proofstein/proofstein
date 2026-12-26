# deskvault build.
#
# Cross-compiles for 64-bit Windows with mingw-w64 (WINCC). The operator
# password hash comes from Openwall's crypt_blowfish 1.3; CRYPT_BLOWFISH_SRC
# points at its unpacked source, which tools/build-all.sh fetches and checks.
#
# `make check` reads the import table of the program. It does not run it.

WINCC   ?= x86_64-w64-mingw32-gcc
OBJDUMP ?= x86_64-w64-mingw32-objdump
CFLAGS  ?= -O2 -g -std=c11 -Wall -Wextra -Wpedantic
CPPFLAGS += -Iinclude -D_WIN32_WINNT=0x0A00 -DUNICODE -D_UNICODE
LDLIBS  += -lbcrypt -lncrypt -ladvapi32 -lsecur32

CRYPT_BLOWFISH_SRC ?= ../crypt_blowfish-1.3

BIN     := deskvault.exe
SRCS    := $(wildcard src/*.c)
OBJS    := $(SRCS:.c=.o)
OW_OBJS := ow_crypt_blowfish.o ow_crypt_gensalt.o ow_wrapper.o
IMPORTS := bcrypt.dll ncrypt.dll ADVAPI32.dll Secur32.dll

.PHONY: all clean check

all: $(BIN)

$(BIN): $(OBJS) $(OW_OBJS)
	$(WINCC) $(CFLAGS) $(LDFLAGS) -o $@ $(OBJS) $(OW_OBJS) $(LDLIBS)

src/%.o: src/%.c $(wildcard include/*.h)
	$(WINCC) $(CFLAGS) $(CPPFLAGS) -isystem $(CRYPT_BLOWFISH_SRC) -c -o $@ $<

ow_%.o: $(CRYPT_BLOWFISH_SRC)/%.c
	$(WINCC) -O2 -fomit-frame-pointer -w -c -o $@ $<

check: $(BIN)
	@for dll in $(IMPORTS); do \
		$(OBJDUMP) -p $(BIN) | grep -qi "DLL Name: $$dll" || { echo "$(BIN) does not import $$dll" >&2; exit 1; }; \
	done; echo "$(BIN) imports $(IMPORTS)"

clean:
	rm -f $(BIN) $(OBJS) $(OW_OBJS)
