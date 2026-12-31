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
SHARED = face popup x11 sound files usb prompt generate term loading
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
      test-web test-page test-popup test-face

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

test-face: build/san/enc
	sh tests/test_face.sh build/san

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
	rm -f "$(DESTDIR)$(PREFIX)/bin/enc" "$(DESTDIR)$(PREFIX)/bin/encd" \
		"$(DESTDIR)$(PREFIX)/bin/enc-face"
	rm -rf "$(DESTDIR)$(PREFIX)/share/enc/face-models"

clean:
	rm -rf build

# ---- face unlock, a beta: only built when you ask for it ----
# Needs a C++ compiler and OpenCV, on Debian: apt install g++ libopencv-dev

CXX      ?= c++
OPENCV   ?= -isystem /usr/include/opencv4
CVLIBS   ?= -lopencv_objdetect -lopencv_dnn -lopencv_videoio -lopencv_imgproc \
            -lopencv_core
MODELS    = build/face-models
ZOO       = https://github.com/opencv/opencv_zoo/raw/48b10fa505aeb51fbd127fc60a5c660040e823b7/models
EYE       = https://storage.openvinotoolkit.org/repositories/open_model_zoo/public/2022.1

face: build/enc build/enc-face $(MODELS)/yunet.onnx $(MODELS)/sface.onnx $(MODELS)/eye.onnx

build/enc-face: face/enc-face.cpp src/face.h
	mkdir -p build
	$(CXX) -std=c++17 -Wall -Wextra $(CFLAGS) $(CPPFLAGS) $(OPENCV) -Isrc $< \
		$(LDFLAGS) $(CVLIBS) -o $@

$(MODELS)/yunet.onnx: URL = $(ZOO)/face_detection_yunet/face_detection_yunet_2023mar.onnx
$(MODELS)/yunet.onnx: SUM = 8f2383e4dd3cfbb4553ea8718107fc0423210dc964f9f4280604804ed2552fa4
$(MODELS)/sface.onnx: URL = $(ZOO)/face_recognition_sface/face_recognition_sface_2021dec.onnx
$(MODELS)/sface.onnx: SUM = 0ba9fbfa01b5270c96627c4ef784da859931e02f04419c829e83484087c34e79
$(MODELS)/eye.onnx: URL = $(EYE)/open-closed-eye-0001/open_closed_eye.onnx
$(MODELS)/eye.onnx: SUM = 4daa100034482525a26c9afb9297c16580a531189e66e3d2b2ac7d32becfd593

# A download only gets its real name once its hash is right.
$(MODELS)/%.onnx:
	mkdir -p $(MODELS)
	curl -fsSL -o $@.part $(URL)
	echo "$(SUM)  $@.part" | sha256sum -c - || { rm -f $@.part; exit 1; }
	mv $@.part $@

install-face: face install
	install -d "$(DESTDIR)$(PREFIX)/bin" "$(DESTDIR)$(PREFIX)/share/enc/face-models"
	install -m 755 build/enc-face "$(DESTDIR)$(PREFIX)/bin"
	install -m 644 $(MODELS)/*.onnx "$(DESTDIR)$(PREFIX)/share/enc/face-models"

.PHONY: face install-face
.PHONY: all install uninstall test test-vault test-noise test-fuzz test-sync test-usb test-tui test-install test-web test-page test-popup test-face fuzz clean
.SECONDARY:
