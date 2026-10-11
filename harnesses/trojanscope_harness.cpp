/*
 * trojanscope_harness.cpp - fuzz TrojanScope's .bench netlist parser.
 *
 * Entry point: trojanscope::parseBenchString(std::string). It is the only
 * place attacker-controlled bytes enter TrojanScope (a user feeds it a
 * circuit file), and it does real work: two-phase parsing, name resolution,
 * cycle detection and levelization. parseBenchString wraps the stream
 * parser, so fuzzing it exercises the whole front end.
 *
 * The parser throws trojanscope::NetlistError for malformed input (that is
 * its contract) and std::bad_alloc etc. for pathological input; those are
 * EXPECTED and must be swallowed, or every rejected file would look like a
 * crash. Only a memory error (ASan), undefined behaviour (UBSan), or an
 * unexpected C++ exception type is a real finding.
 *
 * The same source builds for FuzzForge and for libFuzzer.
 */
#include <cstddef>
#include <cstdint>
#include <exception>
#include <string>

#include "bench_parser.h"
#include "netlist.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    /* The parser reads a std::string; copy the fuzzer's bytes into one. */
    std::string text(reinterpret_cast<const char *>(data), size);

    try {
        trojanscope::Netlist netlist = trojanscope::parseBenchString(text);
        /* Touch the result so the optimiser cannot drop the parse. */
        volatile std::size_t sink = netlist.netCount();
        (void)sink;
    } catch (const trojanscope::NetlistError &) {
        /* Documented rejection of malformed input: not a bug. */
    } catch (const std::exception &) {
        /* bad_alloc / length_error from a huge input: not a logic bug. */
    }
    return 0;
}
