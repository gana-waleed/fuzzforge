# FuzzForge - a coverage-guided fuzzer written from scratch.
#
#   make            build build/fuzzforge and the runtime object
#   make harnesses  build every fuzz target (demo + real portfolio parsers)
#                   for both FuzzForge and libFuzzer, into build/
#   make test       build and run the unit tests (fast; what CI runs)
#   make asan       build the fuzzer itself with ASan+UBSan and rerun tests
#   make maze       quick demo: FuzzForge vs the dumb baseline on maze.c
#   make campaign   the full measured campaign (LONG; not for CI)
#   make clean      remove build/
#
# Toolchain: clang 18 with working -fsanitize-coverage and libFuzzer.

# clang is required: the instrumentation (-fsanitize-coverage=trace-pc-guard)
# and libFuzzer are clang features. A command-line "make CC=..." still wins.
CC       := clang
CXX      := clang++
PYTHON   ?= python3
BUILD    ?= build
WARN     := -Wall -Wextra -Wpedantic
# The fuzzer is plain C11 and must build with zero warnings.
CFLAGS   ?= -std=c11 -O2 -g $(WARN)
CPPFLAGS += -Isrc -D_POSIX_C_SOURCE=200809L -MMD -MP

# ---- Instrumentation flags for FUZZ TARGETS (not the fuzzer itself) -----
# Coverage: edge guards + comparison hooks (the auto-dictionary).
FF_COV   := -fsanitize-coverage=trace-pc-guard,trace-cmp
# Sanitizers: ASan finds memory errors, UBSan finds undefined behaviour.
# Recoverable UBSan + UBSAN_OPTIONS=halt_on_error gives a clean exit code,
# which the executor turns into "crash".
FF_SAN   := -fsanitize=address,undefined
FF_TGT_CFLAGS  := -O1 -g -fno-omit-frame-pointer $(FF_COV) $(FF_SAN)
# The runtime: NO coverage (it must not instrument itself) and -fno-builtin
# so its copy/compare loops are not turned into intercepted libc calls.
FF_RT_CFLAGS   := -O2 -g -fno-builtin -Wall -Wextra
# libFuzzer build of the same harness, for comparison.
LF_CFLAGS      := -O1 -g -fno-omit-frame-pointer -fsanitize=fuzzer,address,undefined

APP        := $(BUILD)/fuzzforge
RT_OBJ     := $(BUILD)/ff_rt.o
# Every fuzzer source except the runtime (ff_rt.c) and the unit-test main.
APP_SRC    := $(filter-out src/ff_rt.c,$(wildcard src/*.c))
APP_OBJ    := $(patsubst src/%.c,$(BUILD)/obj/%.o,$(APP_SRC))

.PHONY: all test asan harnesses maze campaign clean dirs

all: $(APP) $(RT_OBJ)

$(BUILD)/obj/%.o: src/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(APP): $(APP_OBJ)
	$(CC) $(CFLAGS) $^ -o $@

# The runtime is linked into every target; coverage/sanitizers are added by
# the target link, not here.
$(RT_OBJ): src/ff_rt.c src/ff_protocol.h
	@mkdir -p $(dir $@)
	$(CC) -Isrc $(FF_RT_CFLAGS) -c $< -o $@

# ---- Unit tests ---------------------------------------------------------
TEST_SRC := $(wildcard tests/test_*.c)
TEST_OBJ := $(patsubst tests/%.c,$(BUILD)/obj/tests/%.o,$(TEST_SRC))
# The tests link the fuzzer's object files (minus main.c, which has its own
# main()). The tiny fork-server target is built separately, below.
LIB_OBJ  := $(filter-out $(BUILD)/obj/main.o,$(APP_OBJ))
TEST_BIN := $(BUILD)/fuzzforge_tests
TINY_TGT := $(BUILD)/tiny_target

$(BUILD)/obj/tests/%.o: tests/%.c
	@mkdir -p $(dir $@)
	$(CC) $(CPPFLAGS) $(CFLAGS) -c $< -o $@

$(TEST_BIN): $(TEST_OBJ) $(LIB_OBJ)
	$(CC) $(CFLAGS) $^ -o $@

# A minimal instrumented target the fork-server round-trip test drives.
$(TINY_TGT): tests/targets/tiny.c $(RT_OBJ)
	$(CC) -Isrc $(FF_TGT_CFLAGS) $< $(RT_OBJ) -o $@

test: $(TEST_BIN) $(APP) $(RT_OBJ) $(TINY_TGT) $(BUILD)/maze_ff
	$(TEST_BIN)
	@echo "--- end-to-end: FuzzForge finds the maze bug within a fixed budget ---"
	FF_TINY_TARGET=$(TINY_TGT) FF_MAZE_TARGET=$(BUILD)/maze_ff $(TEST_BIN) --e2e
	@echo "all tests passed"

# ---- The fuzzer under sanitizers (self-test) ----------------------------
# Rebuilds the fuzzer's own code with ASan+UBSan and reruns the tests, so a
# memory bug IN THE FUZZER is caught. The instrumented targets it drives are
# reused from the normal build.
asan: $(RT_OBJ) $(TINY_TGT) $(BUILD)/maze_ff
	$(MAKE) --no-print-directory \
	    BUILD=$(BUILD)/asan \
	    CFLAGS="-std=c11 -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined -fno-sanitize-recover=all $(WARN)" \
	    $(BUILD)/asan/fuzzforge_tests
	FF_TINY_TARGET=$(TINY_TGT) FF_MAZE_TARGET=$(BUILD)/maze_ff $(BUILD)/asan/fuzzforge_tests
	FF_TINY_TARGET=$(TINY_TGT) FF_MAZE_TARGET=$(BUILD)/maze_ff $(BUILD)/asan/fuzzforge_tests --e2e
	@echo "asan: the fuzzer's own code ran the tests with no sanitizer findings"

# ---- Fuzz targets -------------------------------------------------------
# $(call ff_target, OUT, SOURCES, EXTRA_CFLAGS, LINKER)
# Builds SOURCES + a harness into a FuzzForge target (OUT) and a libFuzzer
# target (OUT without _ff, plus _lf).
define build_ff
	@mkdir -p $(BUILD)
	$(1) -Isrc $(FF_TGT_CFLAGS) $(3) $(2) $(RT_OBJ) -o $(4)
endef
define build_lf
	@mkdir -p $(BUILD)
	$(1) -Isrc $(LF_CFLAGS) $(3) $(2) -o $(4)
endef

# Demo target: maze.c already defines LLVMFuzzerTestOneInput itself.
$(BUILD)/maze_ff: targets/maze.c $(RT_OBJ)
	$(call build_ff,$(CC),targets/maze.c,,$@)
$(BUILD)/maze_lf: targets/maze.c
	$(call build_lf,$(CC),targets/maze.c,,$@)

# TrojanScope .bench parser (C++17).
TROJAN_SRC := ../trojanscope/src/bench_parser.cpp ../trojanscope/src/netlist.cpp
$(BUILD)/trojanscope_ff: harnesses/trojanscope_harness.cpp $(TROJAN_SRC) $(RT_OBJ)
	$(call build_ff,$(CXX) -std=c++17 -I../trojanscope/src,harnesses/trojanscope_harness.cpp $(TROJAN_SRC),,$@)
$(BUILD)/trojanscope_lf: harnesses/trojanscope_harness.cpp $(TROJAN_SRC)
	$(call build_lf,$(CXX) -std=c++17 -I../trojanscope/src,harnesses/trojanscope_harness.cpp $(TROJAN_SRC),,$@)

# NetGuard CSV/flow parser (C++17).
NETGUARD_SRC := ../netguard/src/csv_parser.cpp ../netguard/src/net_types.cpp ../netguard/src/text_util.cpp
$(BUILD)/netguard_ff: harnesses/netguard_harness.cpp $(NETGUARD_SRC) $(RT_OBJ)
	$(call build_ff,$(CXX) -std=c++17 -I../netguard/src,harnesses/netguard_harness.cpp $(NETGUARD_SRC),,$@)
$(BUILD)/netguard_lf: harnesses/netguard_harness.cpp $(NETGUARD_SRC)
	$(call build_lf,$(CXX) -std=c++17 -I../netguard/src,harnesses/netguard_harness.cpp $(NETGUARD_SRC),,$@)

# FirmSeal image parser + verifier (C99).
FIRMSEAL_SRC := ../firmseal/src/image.c ../firmseal/src/status.c \
                ../firmseal/src/crypto/sha256.c ../firmseal/src/crypto/hmac_sha256.c \
                ../firmseal/src/crypto/ct.c
$(BUILD)/firmseal_ff: harnesses/firmseal_harness.c $(FIRMSEAL_SRC) $(RT_OBJ)
	$(call build_ff,$(CC) -I../firmseal/src,harnesses/firmseal_harness.c $(FIRMSEAL_SRC),,$@)
$(BUILD)/firmseal_lf: harnesses/firmseal_harness.c $(FIRMSEAL_SRC)
	$(call build_lf,$(CC) -I../firmseal/src,harnesses/firmseal_harness.c $(FIRMSEAL_SRC),,$@)

HARNESS_BINS := $(BUILD)/maze_ff $(BUILD)/maze_lf \
                $(BUILD)/trojanscope_ff $(BUILD)/trojanscope_lf \
                $(BUILD)/netguard_ff $(BUILD)/netguard_lf \
                $(BUILD)/firmseal_ff $(BUILD)/firmseal_lf
harnesses: $(APP) $(RT_OBJ) $(HARNESS_BINS)
	@echo "built harnesses: $(notdir $(HARNESS_BINS))"

# ---- Quick maze demo ----------------------------------------------------
maze: $(APP) $(BUILD)/maze_ff $(BUILD)/maze_lf
	$(PYTHON) scripts/run_maze.py

# ---- Full campaign (long) ----------------------------------------------
campaign: $(APP) harnesses
	$(PYTHON) scripts/run_campaign.py

clean:
	rm -rf $(BUILD)

-include $(APP_OBJ:.o=.d) $(TEST_OBJ:.o=.d)
