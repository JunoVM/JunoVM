# Copyright 2026, Dario Casalinuovo.
# SPDX-License-Identifier: LGPL-2.1-or-later
CC      ?= cc
# x86 only: GCC refuses it for other targets
CF_PROT := $(shell $(CC) -fcf-protection -Werror -c -x c /dev/null -o /dev/null >/dev/null 2>&1 && echo -fcf-protection)
CFLAGS  := -std=c11 -D_GNU_SOURCE -D_FILE_OFFSET_BITS=64 -D_TIME_BITS=64 -O2 -g -Wall -Wextra -Werror -fPIC -Iinclude \
           -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fstack-clash-protection $(CF_PROT)
# hardening for every executable and for libjuno.so (not the -static test helpers)
LDFLAGS := -Wl,-z,relro,-z,now,-z,noexecstack
SRCS    := src/spec.c src/error.c src/backend.c src/qemu.c src/probe.c src/specfile.c src/json.c src/ctl.c src/supervisor.c \
           src/ns/start.c src/ns/root.c src/ns/dev.c src/ns/idmap.c src/ns/init.c \
           src/ns/harden.c src/ns/nexus.c src/ns/seccomp.c src/ns/landlock.c src/ns/cgroup.c \
           src/ns/net.c src/ns/fwd.c src/ns/exec.c src/ns/safe.c src/ns/pasta.c src/ns/egress.c src/ns/proxy.c src/ns/route.c src/secret.c src/preset.c src/up.c src/policy.c src/snapshot.c src/image_root.c src/delegate.c src/bclient.c src/imgtar.c src/image.c src/chroot.c src/rules.c src/docker.c
OBJS    := $(SRCS:%.c=build/%.o)

# DIVERSITY=1: a seeded function and data layout per build (xdlinker); the
# seed exists only for the length of `make diverse`
XDLINKER_BIN ?= ../xdlinker/build
ifeq ($(DIVERSITY),1)
CC := $(XDLINKER_BIN)/xdlinker-cc
endif

all: build/libjuno.a build/libjuno.so.0.1.0 build/juno build/juno-init build/juno-qinit build/api_test build/so_test build/json_fuzz build/juno_helper build/juno_helper32 build/nexus_probe build/imgtar_drv

build/%.o: %.c src/image.h src/internal.h src/json.h src/ns/ns.h include/juno.h src/ns/sc_names.inc
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) -c $< -o $@

build/libjuno.a: $(OBJS)
	ar rcs $@ $^

# shared library: only the juno_* API is exported (src/libjuno.map), everything else stays local
build/libjuno.so.0.1.0: $(OBJS) src/libjuno.map
	@mkdir -p build
	$(CC) $(CFLAGS) -shared $(LDFLAGS) -Wl,-soname,libjuno.so.0 -Wl,--version-script=src/libjuno.map $(OBJS) -o $@
	ln -sf libjuno.so.0.1.0 build/libjuno.so.0
	ln -sf libjuno.so.0 build/libjuno.so

build/juno-init: tools/init.c
	@mkdir -p build
	$(CC) $(CFLAGS) -static $< -o $@

build/juno-qinit: tools/qinit.c src/qexec.h
	@mkdir -p build
	$(CC) $(CFLAGS) -static $< -o $@

# the guest initrd: /init is qinit, the rest is the skeleton the guest mounts on
initrd: build/juno-initrd.img

# image roots need overlayfs, cached layers virtio_blk and squashfs, net = nat virtio_net: the guest kernel's
# modules are taken from JUNO_QEMU_MODULES
JUNO_QEMU_MODULES ?= /lib/modules/$(shell uname -r)
JUNO_QEMU_KO = fs/overlayfs/overlay drivers/block/virtio_blk fs/squashfs/squashfs net/core/failover drivers/net/net_failover drivers/net/virtio_net

build/juno-initrd.img: build/juno-qinit FORCE
	rm -rf build/initrd.d
	mkdir -p build/initrd.d/dev build/initrd.d/proc build/initrd.d/sys build/initrd.d/cfg build/initrd.d/newroot build/initrd.d/lib/modules
	install -m 755 build/juno-qinit build/initrd.d/init
	@for m in $(JUNO_QEMU_KO); do \
	n=$${m##*/}; d=build/initrd.d/lib/modules/$$n.ko; \
	ko=$$(ls "$(JUNO_QEMU_MODULES)"/kernel/$$m.ko* 2>/dev/null | head -1); \
	case "$$ko" in \
	"") echo "juno: no $$n.ko under $(JUNO_QEMU_MODULES): image roots or net = nat may not boot (set JUNO_QEMU_MODULES)";; \
	*.xz) xz -dc "$$ko" > $$d;; \
	*.zst) zstd -qdc "$$ko" > $$d;; \
	*.gz) gzip -dc "$$ko" > $$d;; \
	*) cp "$$ko" $$d;; \
	esac; done
	(cd build/initrd.d && find . | cpio -o -H newc --quiet) | gzip -n > $@

build/juno: tools/juno.c build/libjuno.a
	$(CC) $(CFLAGS) $< build/libjuno.a $(LDFLAGS) -o $@

build/api_test: tests/api_test.c build/libjuno.a
	$(CC) $(CFLAGS) -pthread $< build/libjuno.a $(LDFLAGS) -o $@

# links only the public API against the shared library
build/so_test: tests/so_test.c build/libjuno.so.0.1.0
	$(CC) $(CFLAGS) $< -Lbuild -ljuno -Wl,-rpath,'$$ORIGIN' $(LDFLAGS) -o $@

build/imgtar_drv: tests/imgtar_drv.c build/libjuno.a
	$(CC) $(CFLAGS) $< build/libjuno.a $(LDFLAGS) -o $@

build/json_fuzz: tests/json_fuzz.c src/json.c src/json.h
	$(CC) $(CFLAGS) tests/json_fuzz.c src/json.c $(LDFLAGS) -o $@

build/juno_helper: tests/helper.c
	@mkdir -p build
	$(CC) $(CFLAGS) -static $< -o $@

build/nexus_probe: tests/nexus_probe.c src/ns/nexus_abi.h
	@mkdir -p build
	$(CC) $(CFLAGS) -static $< -o $@

# freestanding 32-bit test program; skipped quietly when the compiler cannot build it
build/juno_helper32: tests/helper32.c
	@mkdir -p build
	-@$(CC) -m32 -nostdlib -static -ffreestanding -fno-pic -no-pie -fno-stack-protector -O1 -o $@ $< 2>/dev/null || rm -f $@

# serialize suite runs across checkouts; private runtime dir per run
test-locked:
	@flock $(JUNO_TEST_LOCK) sh -c 'd=$$(mktemp -d /tmp/jx.XXXX); XDG_RUNTIME_DIR=$$d $(MAKE) test; rc=$$?; rmdir $$d 2>/dev/null; exit $$rc'

test: all
	@if [ -e /run/user/$$(id -u)/juno ]; then export JUNO_TEST_RUNUSER_PRE=1; else export JUNO_TEST_RUNUSER_PRE=0; fi; \
	export JUNO_TEST_TMP=$$(mktemp -d /tmp/juno-make.XXXXXX); rc=0; \
	bash tests/run.sh || rc=1; bash tests/shconf.sh || rc=1; ./build/json_fuzz || rc=1; ./build/api_test || rc=1; bash tests/cgroup.sh || rc=1; \
	bash tests/trial_agent.sh || rc=1; bash tests/trial_mail.sh || rc=1; bash tests/install_test.sh || rc=1; \
	bash tests/adversarial.sh || rc=1; bash tests/events.sh || rc=1; bash tests/policy.sh || rc=1; bash tests/mask.sh || rc=1; bash tests/secrets.sh || rc=1; bash tests/route_keepalive.sh || rc=1; bash tests/snapshot.sh || rc=1; bash tests/image_root.sh || rc=1; bash tests/cow.sh || rc=1; bash tests/sh.sh || rc=1; bash tests/chroot_opts.sh || rc=1; bash tests/nexus_ns.sh || rc=1; bash tests/delegate.sh || rc=1; bash tests/disk.sh || rc=1; bash tests/qemu_dryrun.sh || rc=1; bash tests/docker_dryrun.sh || rc=1; bash tests/docker_backend.sh || rc=1; bash tests/qemu_boot.sh || rc=1; bash tests/qemu_hostcell.sh || rc=1; bash tests/qemu_exec.sh || rc=1; bash tests/qemu_image.sh || rc=1; bash tests/qinit_test.sh || rc=1; bash tests/backends.sh || rc=1; bash tests/apparmor.sh || rc=1; bash tests/fuzz_protocol.sh || rc=1; bash tests/fuzz_files.sh || rc=1; bash tests/imgtar.sh || rc=1; bash tests/image_store.sh || rc=1; $(MAKE) -s test-go || rc=1; \
	$(MAKE) -s check-tmp || rc=1; exit $$rc

# Go client tests (stdlib only); JUNO_BIN picks the juno binary under test. SKIP without a go toolchain.
JUNO_BIN ?= $(CURDIR)/build/juno
JUNO_TEST_LOCK ?= /tmp/juno-suite.lock
test-go: all
	@if ! command -v go >/dev/null 2>&1; then echo "SKIP go-tests - no go toolchain on this host"; exit 0; fi; \
	d=$$(mktemp -d "$${JUNO_TEST_TMP:-/tmp}/juno-go.XXXXXX"); \
	(cd go && GOWORK=off GOTOOLCHAIN=local JUNO_BIN=$(JUNO_BIN) TMPDIR=$$d go test -count=1 -v ./... >$$d/out 2>&1); rc=$$?; \
	sed -n 's/^--- PASS: \([A-Za-z0-9_]*\).*/PASS go-\1 - go test/p; s/^--- SKIP: \([A-Za-z0-9_]*\).*/SKIP go-\1 - go test/p; s/^--- FAIL: \([A-Za-z0-9_]*\).*/FAIL go-\1 - go test/p' $$d/out; \
	if [ $$rc -ne 0 ]; then grep -v '^=== ' $$d/out | head -40; fi; \
	$(CURDIR)/build/juno rmtree "$$d"; exit $$rc

test-docker: all
	@bash tests/docker_dryrun.sh
	@JUNO_DOCKER=1 bash tests/docker_backend.sh

# real boots: the running host kernel unless JUNO_QEMU_KERNEL names another
test-qemu: export JUNO_QEMU_KERNEL ?= $(wildcard /boot/vmlinuz-$(shell uname -r))
test-qemu: all
	@bash tests/qemu_dryrun.sh
	@bash tests/qemu_boot.sh
	@bash tests/qemu_hostcell.sh
	@bash tests/qemu_image.sh
	@bash tests/qemu_exec.sh

# src/win/ stubs: syntax-checked only, with MinGW headers when a cross compiler
# exists, else with src/win/win_shim.h; nothing is linked or run on Linux
WINCC     ?= $(shell command -v x86_64-w64-mingw32-gcc 2>/dev/null)
WINSTUBS  := $(wildcard src/win/*.c)
WINFLAGS  := -std=c11 -Wall -Wextra -Werror -Iinclude -fsyntax-only -D_GNU_SOURCE

win-stubs:
	@rc=0; for f in $(WINSTUBS); do \
		if [ -n "$(WINCC)" ]; then \
			$(WINCC) $(WINFLAGS) "$$f" && echo "PASS win-stub $$f (MinGW headers)" || rc=1; \
		else \
			$(CC) $(WINFLAGS) -D_WIN32 "$$f" && echo "PASS win-stub $$f (win_shim.h types)" || rc=1; \
		fi; \
	done; \
	$(CC) $(WINFLAGS) src/platform.h && echo "PASS win-stub src/platform.h (Linux form)" || rc=1; \
	exit $$rc

# win-core: cross syntax-check the portable core with MinGW.  Windows lacks the
# POSIX surface the core uses: src/win/include/ holds the header shims and
# src/win/posix_compat.h (force-included) the missing macros and declarations.
WINSRCS   := src/spec.c src/specfile.c src/json.c src/policy.c src/secret.c src/preset.c src/qemu.c src/win/posix_compat.c
WINCOREFLAGS := -std=gnu11 -fsyntax-only -Wall -Werror=implicit-function-declaration -Werror=int-conversion \
                -Iinclude -Isrc -Isrc/win/include

win-core:
	@if [ -z "$(WINCC)" ]; then echo "FAIL win-core - no x86_64-w64-mingw32-gcc on PATH"; exit 1; fi; \
	rc=0; for f in $(WINSRCS); do \
		if $(WINCC) $(WINCOREFLAGS) -include src/win/posix_compat.h "$$f"; then \
			echo "PASS win-core $$f"; \
		else \
			echo "FAIL win-core $$f"; rc=1; break; \
		fi; \
	done; exit $$rc

.PHONY: win-stubs win-core

diverse:
	$(XDLINKER_BIN)/xdlinker build -- $(MAKE) DIVERSITY=1 all

# two fresh-seed diverse builds: different bytes, the same exported ABI
test-diverse:
	@bash tests/diverse.sh

.PHONY: diverse test-diverse

test-cgroup: all
	@bash tests/cgroup.sh

test-adversarial: all
	@bash tests/adversarial.sh

# nothing may remain under this run's private tree once every script has cleaned up
# (other juno users may have their own /tmp/juno-* directories: they are not ours to judge)
check-tmp:
	@l=$$(ls -A "$$JUNO_TEST_TMP" 2>/dev/null | tr '\n' ' '); \
	if [ -z "$$l" ]; then echo "PASS no-leftover-tmp-dirs - nothing left under this run's private tree $$JUNO_TEST_TMP"; rmdir "$$JUNO_TEST_TMP"; else echo "FAIL no-leftover-tmp-dirs - $$JUNO_TEST_TMP: $$l"; exit 1; fi; \
	u=/run/user/$$(id -u)/juno; \
	if [ "$$JUNO_TEST_RUNUSER_PRE" = 0 ] && [ -e "$$u" ]; then echo "FAIL no-run-user-juno - $$u was created by the suite"; exit 1; else echo "PASS no-run-user-juno - $$u not created by the suite"; fi

# The whole suite under AddressSanitizer + UBSan. The in-cell helpers stay unsanitized.
ASAN     := -fsanitize=address,undefined -fno-sanitize-recover=undefined -fno-omit-frame-pointer -static-libasan
AOBJS    := $(SRCS:%.c=build-asan/%.o)

build-asan/%.o: %.c src/internal.h src/json.h src/ns/ns.h include/juno.h
	@mkdir -p $(dir $@)
	$(CC) $(CFLAGS) $(INITDEF) $(ASAN) -c $< -o $@

build-asan/libjuno.a: $(AOBJS)
	ar rcs $@ $^

build-asan/juno: tools/juno.c tests/asan_defaults.c build-asan/libjuno.a
	$(CC) $(CFLAGS) $(ASAN) $< tests/asan_defaults.c build-asan/libjuno.a $(LDFLAGS) -o $@

build-asan/json_fuzz: tests/json_fuzz.c src/json.c src/json.h
	@mkdir -p build-asan
	$(CC) $(CFLAGS) $(ASAN) tests/json_fuzz.c src/json.c $(LDFLAGS) -o $@

build-asan/api_test: tests/api_test.c build-asan/libjuno.a
	$(CC) $(CFLAGS) $(ASAN) -pthread $< build-asan/libjuno.a $(LDFLAGS) -o $@

test-asan: build/juno-init build-asan/juno build-asan/api_test build-asan/json_fuzz build/juno_helper build/juno_helper32
	@rm -f build-asan/report.*; rc=0; export JUNO_TEST_TMP=$$(mktemp -d /tmp/juno-make.XXXXXX); \
	export JUNO_INIT=$(CURDIR)/build/juno-init JUNO_ASAN=1 ASAN_OPTIONS=detect_leaks=1:log_path=$(CURDIR)/build-asan/report UBSAN_OPTIONS=print_stacktrace=1:log_path=$(CURDIR)/build-asan/report; \
	JUNO=$(CURDIR)/build-asan/juno bash tests/run.sh || rc=1; \
	./build-asan/json_fuzz || rc=1; \
	./build-asan/api_test || rc=1; \
	JUNO=$(CURDIR)/build-asan/juno bash tests/cgroup.sh || rc=1; \
	JUNO=$(CURDIR)/build-asan/juno bash tests/trial_agent.sh || rc=1; \
	JUNO=$(CURDIR)/build-asan/juno bash tests/trial_mail.sh || rc=1; \
	JUNO=$(CURDIR)/build-asan/juno bash tests/install_test.sh || rc=1; \
	JUNO=$(CURDIR)/build-asan/juno bash tests/adversarial.sh || rc=1; \
	JUNO=$(CURDIR)/build-asan/juno bash tests/events.sh || rc=1; \
	JUNO=$(CURDIR)/build-asan/juno bash tests/policy.sh || rc=1; \
	JUNO=$(CURDIR)/build-asan/juno bash tests/mask.sh || rc=1; \
	JUNO=$(CURDIR)/build-asan/juno bash tests/secrets.sh || rc=1; \
	JUNO=$(CURDIR)/build-asan/juno bash tests/snapshot.sh || rc=1; \
	JUNO=$(CURDIR)/build-asan/juno bash tests/cow.sh || rc=1; \
	JUNO=$(CURDIR)/build-asan/juno bash tests/sh.sh || rc=1; \
	JUNO=$(CURDIR)/build-asan/juno bash tests/delegate.sh || rc=1; \
	JUNO=$(CURDIR)/build-asan/juno bash tests/disk.sh || rc=1; \
	JUNO=$(CURDIR)/build-asan/juno bash tests/qemu_dryrun.sh || rc=1; \
	JUNO=$(CURDIR)/build-asan/juno bash tests/apparmor.sh || rc=1; \
	JUNO=$(CURDIR)/build-asan/juno bash tests/fuzz_protocol.sh || rc=1; \
	JUNO=$(CURDIR)/build-asan/juno bash tests/fuzz_files.sh || rc=1; \
	$(MAKE) -s test-go JUNO_BIN=$(CURDIR)/build-asan/juno || rc=1; \
	$(MAKE) -s check-tmp || rc=1; \
	if ls build-asan/report.* >/dev/null 2>&1; then echo "FAIL sanitizer-reports - $$(ls build-asan/report.* | wc -l) report files in build-asan/ (first: $$(head -3 $$(ls build-asan/report.* | head -1) | tr '\n' ' '))"; rc=1; \
	else echo "PASS sanitizer-reports - no ASan/UBSan/LSan report from any process of the suite, including daemons and cell inits"; fi; exit $$rc

PREFIX ?= /usr/local
DESTDIR ?=

# rebuilt every time: it carries PREFIX, which a later make install may change
build/juno.pc: FORCE
	@mkdir -p build
	@printf 'prefix=$(PREFIX)\nlibdir=$${prefix}/lib\nincludedir=$${prefix}/include\n\nName: juno\nDescription: rootless container engine library\nVersion: 0.1.0\nLibs: -L$${libdir} -ljuno\nCflags: -I$${includedir}\n' > $@

install: all build/juno.pc
	install -d $(DESTDIR)$(PREFIX)/bin $(DESTDIR)$(PREFIX)/lib/pkgconfig $(DESTDIR)$(PREFIX)/include
	install -m 755 build/juno $(DESTDIR)$(PREFIX)/bin/juno
	install -d $(DESTDIR)$(PREFIX)/libexec/juno
	install -m 755 build/juno-init $(DESTDIR)$(PREFIX)/libexec/juno/juno-init
	@if command -v cpio >/dev/null 2>&1; then \
		$(MAKE) --no-print-directory initrd && \
		install -m 644 build/juno-initrd.img $(DESTDIR)$(PREFIX)/libexec/juno/juno-initrd.img; \
	else \
		echo "juno: cpio not found: the qemu guest initrd is not installed (install cpio, then make initrd)"; \
	fi
	install -m 644 build/libjuno.a $(DESTDIR)$(PREFIX)/lib/libjuno.a
	install -m 755 build/libjuno.so.0.1.0 $(DESTDIR)$(PREFIX)/lib/libjuno.so.0.1.0
	ln -sf libjuno.so.0.1.0 $(DESTDIR)$(PREFIX)/lib/libjuno.so.0
	ln -sf libjuno.so.0 $(DESTDIR)$(PREFIX)/lib/libjuno.so
	install -m 644 include/juno.h $(DESTDIR)$(PREFIX)/include/juno.h
	install -m 644 build/juno.pc $(DESTDIR)$(PREFIX)/lib/pkgconfig/juno.pc

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/juno $(DESTDIR)$(PREFIX)/libexec/juno/juno-init $(DESTDIR)$(PREFIX)/libexec/juno/juno-initrd.img \
		$(DESTDIR)$(PREFIX)/lib/libjuno.a $(DESTDIR)$(PREFIX)/lib/libjuno.so.0.1.0 $(DESTDIR)$(PREFIX)/lib/libjuno.so.0 $(DESTDIR)$(PREFIX)/lib/libjuno.so \
		$(DESTDIR)$(PREFIX)/include/juno.h $(DESTDIR)$(PREFIX)/lib/pkgconfig/juno.pc

clean:
	rm -rf build build-asan build-fuzz build-fuzz-*
	rm -rf build/initrd.d
	rm -f build/juno-initrd.img

# --- libFuzzer harnesses (clang only; never built by the default target) ---
# default: the three sanitizers; FUZZ_SAN=undefined where RLIMIT_AS is too small for ASan's
# shadow (separate object dir, so differently-instrumented objects never link together)
comma     := ,
FUZZ_SAN  ?= address,undefined
FUZZ_DIR  := build-fuzz$(if $(findstring address,$(FUZZ_SAN)),,-$(subst $(comma),_,$(FUZZ_SAN)))
FUZZ_CC   ?= clang
FUZZ_CFLAGS := -std=c11 -D_GNU_SOURCE -O1 -g -Wall -Wextra -Werror -Iinclude \
               -fsanitize=fuzzer,$(FUZZ_SAN) -fno-sanitize-recover=undefined -fno-omit-frame-pointer \
               -D_FORTIFY_SOURCE=2 -fstack-protector-strong -fstack-clash-protection $(CF_PROT)
FUZZ_OBJS := $(SRCS:%.c=$(FUZZ_DIR)/%.o)
FUZZ_NAMES := ctl specfile policy idmap
FUZZ_BIN  := $(FUZZ_NAMES:%=$(FUZZ_DIR)/fuzz_%)
FUZZ_SECONDS ?= 60

$(FUZZ_DIR)/%.o: %.c src/internal.h src/json.h src/ns/ns.h include/juno.h
	@mkdir -p $(dir $@)
	$(FUZZ_CC) $(FUZZ_CFLAGS) -c $< -o $@

$(FUZZ_DIR)/libjuno.a: $(FUZZ_OBJS)
	ar rcs $@ $^

$(FUZZ_DIR)/fuzz_%: tests/fuzz/fuzz_%.c $(FUZZ_DIR)/libjuno.a
	$(FUZZ_CC) $(FUZZ_CFLAGS) $< $(FUZZ_DIR)/libjuno.a $(LDFLAGS) -o $@

fuzz: $(FUZZ_BIN)

# run each harness for FUZZ_SECONDS from its seed corpus (read-only; new inputs go to $(FUZZ_DIR)/work-NAME); crashes land in $(FUZZ_DIR)/artifacts
fuzz-run: fuzz
	@mkdir -p $(FUZZ_DIR)/artifacts
	@rc=0; for n in $(FUZZ_NAMES); do \
		echo "== fuzz_$$n ($(FUZZ_SECONDS)s)"; \
		mkdir -p $(FUZZ_DIR)/work-$$n; \
		./$(FUZZ_DIR)/fuzz_$$n -max_total_time=$(FUZZ_SECONDS) -max_len=4096 \
			-artifact_prefix=$(FUZZ_DIR)/artifacts/ $(FUZZ_DIR)/work-$$n tests/fuzz/corpus/$$n || rc=1; \
	done; exit $$rc

FORCE:

.PHONY: FORCE all test test-locked test-qemu test-go test-adversarial test-cgroup test-diverse test-asan check-tmp install uninstall clean fuzz fuzz-run initrd
