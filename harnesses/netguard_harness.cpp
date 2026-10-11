/*
 * netguard_harness.cpp - fuzz NetGuard's CSV flow/ARP parser.
 *
 * NetGuard reads two CSV formats (flow records and ARP observations). Both
 * go through EventReader, which checks the header, then splits and
 * validates each data line. This is the code that first touches a hostile
 * log file, so it is the right fuzz entry point.
 *
 * The harness drives the flow reader over the fuzzer's bytes as if they
 * were a whole file, pulling every event out. The first input byte selects
 * flow vs ARP parsing, so one harness covers both with no bias (the
 * coverage feedback explores each). Parsing never throws by contract - a
 * bad line is counted and skipped - so any crash is a real memory/UB bug.
 */
#include <cstddef>
#include <cstdint>
#include <sstream>
#include <string>

#include "csv_parser.hpp"
#include "events.hpp"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
    bool use_arp = (size != 0 && (data[0] & 1u) != 0u);
    /* Drop the selector byte; the rest is the CSV text. */
    const char *body = reinterpret_cast<const char *>(size != 0 ? data + 1 : data);
    std::string text(body, size != 0 ? size - 1 : 0);
    std::istringstream stream(text);

    if (use_arp) {
        netguard::ArpReader reader(stream);
        netguard::ArpEvent event;
        while (reader.next(event)) {
            volatile netguard::Ipv4 sink = event.ip;
            (void)sink;
        }
    } else {
        netguard::FlowReader reader(stream);
        netguard::FlowEvent event;
        while (reader.next(event)) {
            volatile std::uint64_t sink = event.bytes;
            (void)sink;
        }
    }
    return 0;
}
