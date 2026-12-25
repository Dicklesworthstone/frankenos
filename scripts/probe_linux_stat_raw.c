/* Clean-room black-box raw stat sentinel probe (AGENTS.md, plan §32.7, fos-rmv01).
 *
 * Declares no composite types and includes only ISO C11 standard library headers.
 * Receives `<call_kind> <syscall_nr> <fd> <at_flags>`, prefills caller-owned byte
 * buffers with two sentinel bytes at four start alignments, invokes the discovered
 * syscall number raw into `(buf + alignment)`, and emits the raw buffers after
 * LAYOUT_END for immediate in-memory byte-for-byte comparison (discarded unretained).
 */
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

extern long syscall(long number, ...);
extern long write(int fd, const void *buf, size_t count);

enum {
    BUFFER_LEN = 512,
    ALIGNMENT_COUNT = 4,
    SENTINEL_COUNT = 2,
    RUN_COUNT = ALIGNMENT_COUNT * SENTINEL_COUNT
};

static const size_t ALIGNMENTS[ALIGNMENT_COUNT] = {0, 1, 3, 8};
static const unsigned char SENTINELS[SENTINEL_COUNT] = {0xA5, 0x5A};
static const unsigned char MARK_BEGIN[12] = "LAYOUT_BEGIN";
static const unsigned char MARK_END[10] = "LAYOUT_END";

_Alignas(16) static unsigned char g_buffers[RUN_COUNT][BUFFER_LEN];

static int parse_nonneg_long(const char *s, long *out) {
    char *end = NULL;
    long val;
    if (s == NULL || s[0] == '\0') {
        return -1;
    }
    val = strtol(s, &end, 0);
    if (*end != '\0' || val < 0) {
        return -1;
    }
    *out = val;
    return 0;
}

static int write_exact(int fd, const unsigned char *buf, size_t len) {
    size_t done = 0;
    while (done < len) {
        long n = write(fd, buf + done, len - done);
        if (n <= 0) {
            return -1;
        }
        done += (size_t)n;
    }
    return 0;
}

/* A byte buffer for one of the waiting calls. No C layout or syscall
 * number is built into either compiler's entry point. Use the same
 * alignment and full prefix/suffix comparison as the Python caller. */
long wait_buffer(long number, const long *args, size_t slot, unsigned char *page, size_t at) {
    _Alignas(16) unsigned char local[BUFFER_LEN];
    long a[6];
    long result;
    if (slot >= sizeof(a) / sizeof(a[0]) || at >= sizeof(local)) {
        return -2;
    }
    memcpy(a, args, sizeof(a));
    memcpy(local, page, sizeof(local));
    a[slot] = (long)(uintptr_t)(local + at);
    result = syscall(number, a[0], a[1], a[2], a[3], a[4], a[5]);
    memcpy(page, local, sizeof(local));
    return result;
}

int main(int argc, char **argv) {
    long call_kind = 0;
    long syscall_nr = 0;
    long fd = 0;
    long at_flags = 0;
    size_t ai;
    size_t si;

    if (argc != 5
        || parse_nonneg_long(argv[1], &call_kind) != 0
        || parse_nonneg_long(argv[2], &syscall_nr) != 0
        || parse_nonneg_long(argv[3], &fd) != 0
        || parse_nonneg_long(argv[4], &at_flags) != 0
        || (call_kind != 0 && call_kind != 1)) {
        return 2;
    }

    if (write(1, MARK_BEGIN, sizeof(MARK_BEGIN)) != (long)sizeof(MARK_BEGIN)) {
        return 1;
    }

    for (ai = 0; ai < ALIGNMENT_COUNT; ++ai) {
        for (si = 0; si < SENTINEL_COUNT; ++si) {
            size_t idx = ai * SENTINEL_COUNT + si;
            unsigned char *dst = g_buffers[idx] + ALIGNMENTS[ai];
            long rc;
            memset(g_buffers[idx], SENTINELS[si], BUFFER_LEN);
            if (call_kind == 0) {
                rc = syscall(syscall_nr, fd, (void *)dst);
            } else {
                rc = syscall(syscall_nr, fd, (const void *)"", (void *)dst, at_flags);
            }
            if (rc != 0) {
                return 1;
            }
        }
    }

    if (write(1, MARK_END, sizeof(MARK_END)) != (long)sizeof(MARK_END)) {
        return 1;
    }

    if (write_exact(1, &g_buffers[0][0], sizeof(g_buffers)) != 0) {
        return 1;
    }

    return 0;
}
