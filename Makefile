CC      ?= cc
AR      ?= ar
CFLAGS  ?= -O2 -g -fstack-protector-strong -D_FORTIFY_SOURCE=2
WARN     = -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wconversion
SANITIZE = -O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all \
           -fno-omit-frame-pointer
INC      = -Iinclude -Isrc -Ibuild
LIBS     = -lsodium -lm -pthread
PREFIX  ?= $(HOME)/.local

ENGINE = vault file
NET    = noise net code
SHARED = popup x11 sound files usb prompt generate term loading
CLIENT = main tui remote $(SHARED) $(NET)
SERVER = server web http store $(SHARED) $(NET)
HDR    = include/enc.h $(wildcard src/*.h) build/words.h build/assets.h

all: build/enc build/encd

build/libenc.a: $(ENGINE:%=build/%.o)
	$(AR) rcs $@ $^

build/enc: $(CLIENT:%=build/%.o) build/libenc.a
	$(CC) $(CFLAGS) $^ $(LDFLAGS) $(LIBS) -o $@

build/encd: $(SERVER:%=build/%.o) build/libenc.a
	$(CC) $(CFLAGS) $^ $(LDFLAGS) $(LIBS) -o $@

build/%.o: src/%.c $(HDR)
	$(CC) $(WARN) $(CFLAGS) $(CPPFLAGS) $(INC) -c $< -o $@

# Turn the word list into a C array.
build/words.h: data/wordlist.txt
	mkdir -p build/san
	awk 'BEGIN { print "static const char *const WORDS[] = {" } \
	     { printf "    \"%s\",\n", $$1 } \
	     END { print "};\n#define WORD_COUNT " NR }' $< > $@

# Put the web page inside encd, as C arrays.
build/assets.h: web/index.html web/app.js web/style.css web/icon.svg
	mkdir -p build/san
	for f in $^; do \
		name=$$(basename $$f | tr '.' '_'); \
		echo "static const unsigned char asset_$$name[] = {"; \
		od -An -v -tu1 $$f | sed 's/[0-9][0-9]*/&,/g'; \
		echo "};"; \
	done > $@

# ---- tests: everything again, with the memory-bug detectors on ----

build/san/%.o: src/%.c $(HDR)
	$(CC) $(WARN) $(SANITIZE) $(CPPFLAGS) $(INC) -c $< -o $@

build/san/enc: $(CLIENT:%=build/san/%.o) $(ENGINE:%=build/san/%.o)
	$(CC) $(SANITIZE) $^ $(LDFLAGS) $(LIBS) -o $@

build/san/encd: $(SERVER:%=build/san/%.o) $(ENGINE:%=build/san/%.o)
	$(CC) $(SANITIZE) $^ $(LDFLAGS) $(LIBS) -o $@

build/test_vault: tests/test_vault.c $(ENGINE:%=build/san/%.o)
	$(CC) $(WARN) $(SANITIZE) $(CPPFLAGS) $(INC) $^ $(LDFLAGS) $(LIBS) -o $@

build/test_noise: tests/test_noise.c tests/noise_vector.h build/san/noise.o
	$(CC) $(WARN) $(SANITIZE) $(CPPFLAGS) $(INC) tests/test_noise.c \
		build/san/noise.o $(LDFLAGS) $(LIBS) -o $@

# fuzz.c includes vault.c itself
build/fuzz: tests/fuzz.c src/vault.c build/san/file.o
	$(CC) $(WARN) $(SANITIZE) $(CPPFLAGS) $(INC) tests/fuzz.c \
		build/san/file.o $(LDFLAGS) $(LIBS) -o $@

# Independent suites: "make -j4 test" runs them side by side.
test: test-vault test-noise test-fuzz test-sync test-usb test-tui test-install \
      test-web test-page test-popup

test-vault: build/test_vault
	./build/test_vault

test-noise: build/test_noise
	./build/test_noise

test-fuzz: build/fuzz
	./build/fuzz

test-sync: build/san/enc build/san/encd
	sh tests/test_sync.sh build/san

test-usb: build/san/enc build/san/encd
	sh tests/test_usb.sh build/san

test-tui: build/san/enc build/san/encd
	sh tests/test_tui.sh build/san

test-web: build/san/enc build/san/encd build/encd
	sh tests/test_web.sh build/san

test-page: build/san/enc build/san/encd
	sh tests/test_page.sh build/san $(SHOTS)

build/test_popup: tests/test_popup.c build/san/popup.o build/san/x11.o \
		$(filter-out build/san/main.o build/san/popup.o build/san/x11.o,$(CLIENT:%=build/san/%.o)) \
		$(ENGINE:%=build/san/%.o)
	$(CC) $(WARN) $(SANITIZE) $(CPPFLAGS) $(INC) $^ $(LDFLAGS) $(LIBS) -o $@

test-popup: build/test_popup build/san/enc build/san/encd
	./build/test_popup $(SHOTS)
	sh tests/test_popup.sh build/san

test-install:
	sh tests/test_install.sh .

fuzz: build/fuzz
	./build/fuzz 1000000 $$(date +%s)

# "make install" is for you only; "sudo make install PREFIX=/usr/local" is for
# everyone on this computer.
install: all
	install -d "$(DESTDIR)$(PREFIX)/bin"
	install -m 755 build/enc build/encd "$(DESTDIR)$(PREFIX)/bin"

uninstall:
	rm -f "$(DESTDIR)$(PREFIX)/bin/enc" "$(DESTDIR)$(PREFIX)/bin/encd"

clean:
	rm -rf build

.PHONY: all install uninstall test test-vault test-noise test-fuzz test-sync test-usb test-tui test-install test-web test-page test-popup fuzz clean
.SECONDARY:
