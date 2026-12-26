# courierd build.
#
# Requires OpenSSL 3.5 or newer and Botan 3.6 or newer: the handheld listener
# offers a hybrid ML-KEM group through OpenSSL, and the depot link uses ML-KEM
# through Botan.

CXX      ?= g++
CXXFLAGS ?= -O2 -g -std=c++20 -Wall -Wextra -Wpedantic
CPPFLAGS += -Iinclude $(shell pkg-config --cflags botan-3)
LDLIBS   += $(shell pkg-config --libs botan-3) -lssl -lcrypto

BIN      := courierd
SRCS     := $(wildcard src/*.cpp)
OBJS     := $(SRCS:.cpp=.o)

.PHONY: all clean check

all: $(BIN)

$(BIN): $(OBJS)
	$(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ $(OBJS) $(LDLIBS)

src/%.o: src/%.cpp $(wildcard include/*.hpp)
	$(CXX) $(CXXFLAGS) $(CPPFLAGS) -c -o $@ $<

check: $(BIN)
	./$(BIN) etc/courierd.conf

clean:
	rm -f $(BIN) $(OBJS)
