/*
 * report.c - ff_fuzzer_write_reports(): the --json stats file and the
 * self-contained HTML report with an inline-SVG "edges over time" plot.
 *
 * Both are built into a string buffer and written atomically-ish (to a
 * temp file, then renamed) so a reader never sees a half-written report
 * while the fuzzer keeps running.
 */
#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fuzzer.h"
#include "util.h"

/* Write sb to out_dir/name via a temporary file + rename. */
static void ff_write_atomic(const char *out_dir, const char *name, const ff_sbuf_t *sb)
{
    char tmp[4160];
    char final[4096];

    snprintf(final, sizeof final, "%s/%s", out_dir, name);
    snprintf(tmp, sizeof tmp, "%s/.%s.tmp", out_dir, name);
    if (ff_write_file(tmp, sb->data, sb->len) == 0) {
        rename(tmp, final);
    }
}

/* ---- JSON -------------------------------------------------------------- */

static void ff_build_json(ff_fuzzer_t *fz, ff_sbuf_t *sb)
{
    uint64_t elapsed_ms = (ff_now_ns() - fz->start_ns) / 1000000ull;
    double seconds = (double)elapsed_ms / 1000.0;
    size_t i;

    ff_sb_puts(sb, "{\n");
    ff_sb_puts(sb, "  \"tool\": \"fuzzforge\",\n");
    ff_sb_printf(sb, "  \"seed\": %llu,\n", (unsigned long long)fz->opt.seed);
    ff_sb_puts(sb, "  \"target\": ");
    ff_sb_json_string(sb, fz->opt.argv[0]);
    ff_sb_puts(sb, ",\n");
    ff_sb_printf(sb, "  \"elapsed_ms\": %llu,\n", (unsigned long long)elapsed_ms);
    ff_sb_printf(sb, "  \"execs\": %llu,\n", (unsigned long long)fz->total_execs);
    ff_sb_printf(sb, "  \"execs_per_sec\": %.1f,\n",
                 seconds > 0.0 ? (double)fz->total_execs / seconds : 0.0);
    ff_sb_printf(sb, "  \"edges_covered\": %u,\n", fz->edges_covered);
    ff_sb_printf(sb, "  \"edges_instrumented\": %u,\n", fz->exec.guard_count);
    ff_sb_printf(sb, "  \"corpus_size\": %zu,\n", fz->corpus.count);
    ff_sb_printf(sb, "  \"corpus_favored\": %zu,\n", fz->corpus.favored_count);
    ff_sb_printf(sb, "  \"corpus_bytes\": %llu,\n", (unsigned long long)fz->corpus.total_bytes);
    ff_sb_printf(sb, "  \"unique_crashes\": %zu,\n", fz->crash_count);
    ff_sb_printf(sb, "  \"total_crashes\": %llu,\n", (unsigned long long)fz->total_crashes);
    ff_sb_printf(sb, "  \"timeouts\": %llu,\n", (unsigned long long)fz->exec_timeouts);
    ff_sb_printf(sb, "  \"auto_dict_tokens\": %zu,\n", fz->auto_dict.count);
    ff_sb_printf(sb, "  \"forkserver_restarts\": %llu,\n", (unsigned long long)fz->exec.restarts);
    ff_sb_printf(sb, "  \"last_new_path_ms\": %llu,\n",
                 (unsigned long long)fz->last_new_path_ms);

    ff_sb_puts(sb, "  \"crashes\": [");
    for (i = 0; i < fz->crash_count; i++) {
        ff_crash_bucket_t *c = &fz->crashes[i];
        ff_sb_puts(sb, i == 0u ? "\n" : ",\n");
        ff_sb_puts(sb, "    {\"summary\": ");
        ff_sb_json_string(sb, c->summary);
        ff_sb_puts(sb, ", \"status\": ");
        ff_sb_json_string(sb, c->status);
        ff_sb_printf(sb, ", \"hash\": \"%016llx\"", (unsigned long long)c->hash);
        ff_sb_printf(sb, ", \"count\": %llu", (unsigned long long)c->count);
        ff_sb_printf(sb, ", \"input_len\": %zu", c->input_len);
        ff_sb_printf(sb, ", \"first_found_ms\": %llu", (unsigned long long)c->first_found_ms);
        ff_sb_puts(sb, ", \"reproducer\": ");
        ff_sb_json_string(sb, c->filename);
        ff_sb_puts(sb, "}");
    }
    ff_sb_puts(sb, fz->crash_count != 0u ? "\n  ],\n" : "],\n");

    ff_sb_puts(sb, "  \"timeline\": [");
    for (i = 0; i < fz->timeline_count; i++) {
        ff_cov_point_t *p = &fz->timeline[i];
        ff_sb_puts(sb, i == 0u ? "\n" : ",\n");
        ff_sb_printf(sb,
                     "    {\"t_ms\": %llu, \"execs\": %llu, \"edges\": %u, "
                     "\"corpus\": %u, \"crashes\": %u}",
                     (unsigned long long)p->time_ms, (unsigned long long)p->execs, p->edges,
                     p->corpus, p->crashes);
    }
    ff_sb_puts(sb, fz->timeline_count != 0u ? "\n  ]\n" : "]\n");
    ff_sb_puts(sb, "}\n");
}

/* ---- HTML -------------------------------------------------------------- */

/* The CSS: light by default, dark via a media query, with CSS variables so
 * both themes are one rule set. Kept inline so the file opens with no
 * network and no extra files. */
static const char *kHtmlHead =
    "<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">\n"
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n"
    "<title>FuzzForge report</title>\n"
    "<style>\n"
    ":root{--bg:#f7f7f8;--panel:#fff;--fg:#1a1a1c;--muted:#6b7177;--line:#e2e4e8;\n"
    "  --accent:#2d6cdf;--crash:#c0362c;--ok:#2e7d32;--plot:#2d6cdf;--grid:#e8eaee;}\n"
    "@media (prefers-color-scheme:dark){:root{--bg:#15171a;--panel:#1d2024;--fg:#e8e9ec;\n"
    "  --muted:#9aa0a6;--line:#2c3036;--accent:#6ea0ff;--crash:#ff6b5e;--ok:#7bd88f;\n"
    "  --plot:#6ea0ff;--grid:#262a30;}}\n"
    "*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);\n"
    "  font:15px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}\n"
    ".wrap{max-width:900px;margin:0 auto;padding:24px 16px}\n"
    "h1{font-size:22px;margin:0 0 2px}.sub{color:var(--muted);margin:0 0 20px}\n"
    ".grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-bottom:20px}\n"
    ".card{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px}\n"
    ".card .k{color:var(--muted);font-size:12px;text-transform:uppercase;letter-spacing:.04em}\n"
    ".card .v{font-size:24px;font-weight:600;margin-top:4px}\n"
    ".panel{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px;margin-bottom:20px}\n"
    ".panel h2{font-size:15px;margin:0 0 12px}\n"
    "svg{width:100%;height:auto;display:block}\n"
    "table{width:100%;border-collapse:collapse;font-size:14px}\n"
    "th,td{text-align:left;padding:7px 8px;border-bottom:1px solid var(--line);vertical-align:top}\n"
    "th{color:var(--muted);font-weight:600;font-size:12px;text-transform:uppercase}\n"
    "code{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px}\n"
    ".crash{color:var(--crash);font-weight:600}.ok{color:var(--ok);font-weight:600}\n"
    ".foot{color:var(--muted);font-size:12px;margin-top:24px}\n"
    "</style></head><body><div class=\"wrap\">\n";

static void ff_html_stat(ff_sbuf_t *sb, const char *key, const char *value_html)
{
    ff_sb_printf(sb, "<div class=\"card\"><div class=\"k\">%s</div><div class=\"v\">%s</div></div>\n",
                 key, value_html);
}

/*
 * The plot. X axis is time, Y axis is edges covered. The timeline is a step
 * function (edges only ever go up), so a step path (horizontal then
 * vertical) is drawn rather than straight diagonals, which would imply
 * coverage appeared gradually between samples when it did not.
 */
static void ff_html_plot(ff_fuzzer_t *fz, ff_sbuf_t *sb)
{
    const double width = 860.0;
    const double height = 260.0;
    const double pad_l = 48.0;
    const double pad_b = 28.0;
    const double pad_t = 10.0;
    const double pad_r = 10.0;
    double plot_w = width - pad_l - pad_r;
    double plot_h = height - pad_t - pad_b;
    uint64_t max_t = 1;
    uint32_t max_e = 1;
    size_t i;
    int grid;

    for (i = 0; i < fz->timeline_count; i++) {
        if (fz->timeline[i].time_ms > max_t) {
            max_t = fz->timeline[i].time_ms;
        }
        if (fz->timeline[i].edges > max_e) {
            max_e = fz->timeline[i].edges;
        }
    }

    ff_sb_printf(sb, "<svg viewBox=\"0 0 %.0f %.0f\" role=\"img\" "
                     "aria-label=\"edges covered over time\">\n", width, height);
    /* Horizontal grid lines with Y labels (edge counts). */
    for (grid = 0; grid <= 4; grid++) {
        double y = pad_t + plot_h * (double)grid / 4.0;
        uint32_t value = max_e - max_e * (uint32_t)grid / 4u;
        ff_sb_printf(sb, "<line x1=\"%.1f\" y1=\"%.1f\" x2=\"%.1f\" y2=\"%.1f\" "
                         "stroke=\"var(--grid)\"/>\n", pad_l, y, width - pad_r, y);
        ff_sb_printf(sb, "<text x=\"%.1f\" y=\"%.1f\" fill=\"var(--muted)\" font-size=\"11\" "
                         "text-anchor=\"end\">%u</text>\n", pad_l - 6.0, y + 3.0, value);
    }
    /* X axis labels: start and end time. */
    ff_sb_printf(sb, "<text x=\"%.1f\" y=\"%.1f\" fill=\"var(--muted)\" font-size=\"11\">0s</text>\n",
                 pad_l, height - 8.0);
    ff_sb_printf(sb, "<text x=\"%.1f\" y=\"%.1f\" fill=\"var(--muted)\" font-size=\"11\" "
                     "text-anchor=\"end\">%llus</text>\n", width - pad_r, height - 8.0,
                 (unsigned long long)(max_t / 1000u));

    /* The step path. */
    ff_sb_puts(sb, "<path fill=\"none\" stroke=\"var(--plot)\" stroke-width=\"2\" d=\"");
    for (i = 0; i < fz->timeline_count; i++) {
        double x = pad_l + plot_w * (double)fz->timeline[i].time_ms / (double)max_t;
        double y = pad_t + plot_h * (1.0 - (double)fz->timeline[i].edges / (double)max_e);
        if (i == 0u) {
            ff_sb_printf(sb, "M %.1f %.1f", x, y);
        } else {
            double prev_y = pad_t + plot_h * (1.0 - (double)fz->timeline[i - 1u].edges / (double)max_e);
            ff_sb_printf(sb, " L %.1f %.1f L %.1f %.1f", x, prev_y, x, y);
        }
    }
    ff_sb_puts(sb, "\"/>\n");

    /* Mark each crash's first appearance with a vertical line. */
    for (i = 0; i < fz->crash_count; i++) {
        double x = pad_l + plot_w * (double)fz->crashes[i].first_found_ms / (double)max_t;
        ff_sb_printf(sb, "<line x1=\"%.1f\" y1=\"%.1f\" x2=\"%.1f\" y2=\"%.1f\" "
                         "stroke=\"var(--crash)\" stroke-width=\"1\" "
                         "stroke-dasharray=\"3 2\"/>\n", x, pad_t, x, pad_t + plot_h);
    }
    ff_sb_puts(sb, "</svg>\n");
}

static void ff_build_html(ff_fuzzer_t *fz, ff_sbuf_t *sb)
{
    uint64_t elapsed_ms = (ff_now_ns() - fz->start_ns) / 1000000ull;
    double seconds = (double)elapsed_ms / 1000.0;
    char buffer[64];
    size_t i;

    ff_sb_puts(sb, kHtmlHead);
    ff_sb_puts(sb, "<h1>FuzzForge report</h1>\n<p class=\"sub\">target <code>");
    ff_sb_html(sb, fz->opt.argv[0]);
    snprintf(buffer, sizeof buffer, "%.1f", seconds);
    ff_sb_printf(sb, "</code> &middot; seed %llu &middot; %s s</p>\n",
                 (unsigned long long)fz->opt.seed, buffer);

    ff_sb_puts(sb, "<div class=\"grid\">\n");
    snprintf(buffer, sizeof buffer, "%llu", (unsigned long long)fz->total_execs);
    ff_html_stat(sb, "executions", buffer);
    snprintf(buffer, sizeof buffer, "%.0f/s",
             seconds > 0.0 ? (double)fz->total_execs / seconds : 0.0);
    ff_html_stat(sb, "throughput", buffer);
    snprintf(buffer, sizeof buffer, "%u / %u", fz->edges_covered, fz->exec.guard_count);
    ff_html_stat(sb, "edges", buffer);
    snprintf(buffer, sizeof buffer, "%zu", fz->corpus.count);
    ff_html_stat(sb, "corpus", buffer);
    snprintf(buffer, sizeof buffer, "<span class=\"%s\">%zu</span>",
             fz->crash_count != 0u ? "crash" : "ok", fz->crash_count);
    ff_html_stat(sb, "unique crashes", buffer);
    snprintf(buffer, sizeof buffer, "%llu", (unsigned long long)fz->exec_timeouts);
    ff_html_stat(sb, "timeouts", buffer);
    ff_sb_puts(sb, "</div>\n");

    ff_sb_puts(sb, "<div class=\"panel\"><h2>Edges covered over time</h2>\n");
    ff_html_plot(fz, sb);
    ff_sb_puts(sb, "<p class=\"sub\" style=\"margin:8px 0 0\">Dashed red lines mark the "
                   "first appearance of each unique crash.</p></div>\n");

    ff_sb_puts(sb, "<div class=\"panel\"><h2>Crashes</h2>\n");
    if (fz->crash_count == 0u) {
        ff_sb_puts(sb, "<p class=\"ok\">No crashes found in this budget.</p>\n");
    } else {
        ff_sb_puts(sb, "<table><thead><tr><th>#</th><th>Signature</th><th>Status</th>"
                       "<th>Count</th><th>First seen</th><th>Reproducer</th></tr></thead><tbody>\n");
        for (i = 0; i < fz->crash_count; i++) {
            ff_crash_bucket_t *c = &fz->crashes[i];
            ff_sb_printf(sb, "<tr><td>%zu</td><td class=\"crash\"><code>", i + 1);
            ff_sb_html(sb, c->summary);
            ff_sb_puts(sb, "</code></td><td><code>");
            ff_sb_html(sb, c->status);
            ff_sb_printf(sb, "</code></td><td>%llu</td><td>%llu ms</td><td><code>",
                         (unsigned long long)c->count, (unsigned long long)c->first_found_ms);
            ff_sb_html(sb, c->filename);
            ff_sb_puts(sb, "</code></td></tr>\n");
        }
        ff_sb_puts(sb, "</tbody></table>\n");
    }
    ff_sb_puts(sb, "</div>\n");

    ff_sb_puts(sb, "<p class=\"foot\">Generated by FuzzForge &middot; a coverage-guided "
                   "fuzzer by Gana Waleed. Numbers are from this single run on a shared "
                   "cloud VM.</p>\n");
    ff_sb_puts(sb, "</div></body></html>\n");
}

void ff_fuzzer_write_reports(ff_fuzzer_t *fz, bool final)
{
    (void)final;
    if (fz->opt.json) {
        ff_sbuf_t sb;
        ff_sb_init(&sb);
        ff_build_json(fz, &sb);
        ff_write_atomic(fz->opt.out_dir, "stats.json", &sb);
        ff_sb_free(&sb);
    }
    if (fz->opt.html) {
        ff_sbuf_t sb;
        ff_sb_init(&sb);
        ff_build_html(fz, &sb);
        ff_write_atomic(fz->opt.out_dir, "report.html", &sb);
        ff_sb_free(&sb);
    }
}
