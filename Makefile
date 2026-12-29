# AUFHEBER-VISOR v4.1.0 Hermetic Hardened Makefile
# Zero ../ parent escapes: compiles strictly from local include/, src/, tests/,
# and vendored third_party/aufheber_core/.

CC       ?= gcc
AR       ?= ar
PREFIX   ?= /usr/local

INCLUDES := -Iinclude -Ithird_party/aufheber_core/include

BASE_CFLAGS := -std=c11 -O3 -fPIC -fvisibility=hidden \
               -ffunction-sections -fdata-sections \
               -fstack-protector-strong -D_FORTIFY_SOURCE=2 \
               -Wall -Wextra -Werror $(INCLUDES)

STRICT_CFLAGS := $(BASE_CFLAGS) -Wformat=2 -Wshadow

SAN_CFLAGS := -std=c11 -O1 -g -fno-omit-frame-pointer \
              -fsanitize=address,undefined -Wall -Wextra -Werror $(INCLUDES)

HARDENED_LDFLAGS := -Wl,-z,relro,-z,now,-z,noexecstack -Wl,--gc-sections -pthread -lm
SAN_LDFLAGS      := -fsanitize=address,undefined -pthread -lm

CORE_SRCS := \
	third_party/aufheber_core/src/alkahest_seal.c \
	third_party/aufheber_core/src/stella_v5_verifier.c \
	third_party/aufheber_core/src/sol_crypto_ed25519_v5.c

OBJS := \
	build/aufheber_visor.o \
	build/alkahest_seal.o \
	build/stella_v5_verifier.o \
	build/sol_crypto_ed25519_v5.o

.PHONY: all test sanitize fuzz check-hardening nano install clean

all: libaufheber_visor.a libaufheber_visor.so aufheber_visor_bench aufheber_visor_nano

build data assets:
	mkdir -p $@

build/aufheber_visor.o: src/aufheber_visor.c include/aufheber_visor.h | build
	$(CC) $(STRICT_CFLAGS) -c src/aufheber_visor.c -o $@

build/alkahest_seal.o: third_party/aufheber_core/src/alkahest_seal.c | build
	$(CC) $(BASE_CFLAGS) -c $< -o $@

build/stella_v5_verifier.o: third_party/aufheber_core/src/stella_v5_verifier.c | build
	$(CC) $(BASE_CFLAGS) -c $< -o $@

build/sol_crypto_ed25519_v5.o: third_party/aufheber_core/src/sol_crypto_ed25519_v5.c | build
	$(CC) $(BASE_CFLAGS) -c $< -o $@

libaufheber_visor.a: $(OBJS)
	$(AR) rcs $@ $(OBJS)

libaufheber_visor.so: $(OBJS)
	$(CC) -shared -o $@ $(OBJS) $(HARDENED_LDFLAGS)

aufheber_visor_bench: src/aufheber_visor_bench.c libaufheber_visor.a | data
	$(CC) $(STRICT_CFLAGS) -fPIE -pie src/aufheber_visor_bench.c libaufheber_visor.a -o $@ $(HARDENED_LDFLAGS)

# Freestanding zero-libc minimal footprint binary (x86_64 Linux)
aufheber_visor_nano: src/aufheber_visor_nano.c | data
	$(CC) -Os -nostdlib -static -ffreestanding -fno-builtin -fno-stack-protector -fno-asynchronous-unwind-tables \
	      -Wall -Wextra -Werror -Wl,-z,noexecstack -Wl,--gc-sections src/aufheber_visor_nano.c -o $@

nano: aufheber_visor_nano | data
	./aufheber_visor_nano > data/aufheber_visor_v4_nano.json
	cat data/aufheber_visor_v4_nano.json

test: aufheber_visor_bench aufheber_visor_nano | data
	./aufheber_visor_bench data/aufheber_visor_v4_bench.json
	./aufheber_visor_nano > data/aufheber_visor_v4_nano.json

sanitize: | build data
	$(CC) $(SAN_CFLAGS) src/aufheber_visor_bench.c src/aufheber_visor.c $(CORE_SRCS) -o build/aufheber_visor_bench_san $(SAN_LDFLAGS)
	ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./build/aufheber_visor_bench_san /tmp/aufheber_visor_v4_san_bench.json
	$(CC) $(SAN_CFLAGS) -DAV_FUZZ_STANDALONE tests/fuzz_visor.c src/aufheber_visor.c $(CORE_SRCS) -o build/aufheber_visor_fuzz_san $(SAN_LDFLAGS)
	ASAN_OPTIONS=detect_leaks=0:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 ./build/aufheber_visor_fuzz_san 100000 data/aufheber_visor_v4_fuzz.json

fuzz: | build data
	$(CC) $(STRICT_CFLAGS) -DAV_FUZZ_STANDALONE tests/fuzz_visor.c libaufheber_visor.a -o build/aufheber_visor_fuzz $(HARDENED_LDFLAGS)
	./build/aufheber_visor_fuzz 100000 data/aufheber_visor_v4_fuzz.json

check-hardening: libaufheber_visor.so aufheber_visor_bench aufheber_visor_nano
	@echo "=== ELF Hardening Audit (libaufheber_visor.so) ==="
	@readelf -lW libaufheber_visor.so | grep -E 'GNU_RELRO|GNU_STACK'
	@readelf -dW libaufheber_visor.so | grep -E 'BIND_NOW|FLAGS'
	@echo "=== Audited Hardware PKU WRPKRU/RDPKRU/LFENCE Disassembly Check ==="
	@objdump -d libaufheber_visor.so | grep -E 'rdpkru|wrpkru|lfence' | head -n 12
	@echo "=== Audited Spectre-v1 Branchless SBB Mask Check ==="
	@objdump -d build/aufheber_visor.o | grep -E 'sbb ' | head -n 6
	@echo "=== Freestanding Nano ELF Size ==="
	@ls -l aufheber_visor_nano
	@echo "=== Exported dynamic symbols (AV_API only) ==="
	@nm -D --defined-only libaufheber_visor.so

install: all
	install -d $(DESTDIR)$(PREFIX)/include/aufheber_visor $(DESTDIR)$(PREFIX)/lib/pkgconfig
	install -m 644 include/aufheber_visor.h third_party/aufheber_core/include/*.h $(DESTDIR)$(PREFIX)/include/aufheber_visor/
	install -m 644 libaufheber_visor.a $(DESTDIR)$(PREFIX)/lib/
	install -m 755 libaufheber_visor.so $(DESTDIR)$(PREFIX)/lib/
	install -m 644 aufheber-visor.pc $(DESTDIR)$(PREFIX)/lib/pkgconfig/

clean:
	rm -rf build libaufheber_visor.a libaufheber_visor.so aufheber_visor_bench aufheber_visor_nano
