# Makefile for hybrid-network-scanner
#
# Builds src/c/packet_parser.c into build/libpacketparser.so for the
# Python ctypes bindings, and drives the test suites.

CC        := gcc
CFLAGS    := -O3 -fPIC -Wall -Wextra -std=c11
LDFLAGS   := -shared

SRC_DIR   := src/c
BUILD_DIR := build

LIB_NAME  := libpacketparser.so
LIB       := $(BUILD_DIR)/$(LIB_NAME)

SRCS      := $(SRC_DIR)/packet_parser.c
HEADERS   := $(SRC_DIR)/packet_parser.h

PYTHON    := python3

.PHONY: all build test test-c test-python clean valgrind

all: build

build: $(LIB)

$(LIB): $(SRCS) $(HEADERS)
	@mkdir -p $(BUILD_DIR)
	$(CC) $(CFLAGS) $(LDFLAGS) -o $@ $(SRCS)

test: build test-c test-python

test-c: $(BUILD_DIR)/test_c_parser
	$(BUILD_DIR)/test_c_parser

$(BUILD_DIR)/test_c_parser: tests/test_c_parser.c $(SRCS) $(HEADERS)
	@mkdir -p $(BUILD_DIR)
	$(CC) -O0 -g -Wall -Wextra -std=c11 -I$(SRC_DIR) -o $@ tests/test_c_parser.c $(SRC_DIR)/packet_parser.c

test-python: build
	$(PYTHON) -m pytest tests/test_scanner.py -v

valgrind: $(BUILD_DIR)/test_c_parser
	valgrind --leak-check=full --error-exitcode=1 $(BUILD_DIR)/test_c_parser

clean:
	rm -rf $(BUILD_DIR)
