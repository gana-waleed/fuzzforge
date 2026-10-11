/*
 * ui.h - the terminal UI: a one-line live status plus scrolling events.
 *
 * The status line is redrawn in place with a carriage return, so a long
 * run shows one updating line (execs/s, edges, corpus, crashes, time since
 * the last new path) instead of thousands of lines. Events (new crash,
 * startup notes) are printed ABOVE it. When stdout is not a terminal, or
 * -quiet is set, the status line is suppressed and only events are printed,
 * which keeps CI logs clean.
 */
#ifndef FF_UI_H
#define FF_UI_H

#include "fuzzer.h"

/* Call once before the loop and once after (prints the final summary). */
void ff_ui_begin(void);
void ff_ui_end(ff_fuzzer_t *fz);

/* Redraw the live status line from the current stats. */
void ff_ui_status(ff_fuzzer_t *fz);

/* Print one event line above the status line. 'important' is reserved for
 * future colouring; it is accepted now so callers do not change later. */
void ff_ui_event(bool important, const char *fmt, ...) __attribute__((format(printf, 2, 3)));

/* "1h02m", "3.5s", "750ms": a compact human duration from milliseconds. */
void ff_ui_format_duration(uint64_t ms, char *out, size_t out_len);

#endif /* FF_UI_H */
