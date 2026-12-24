/*
 * Unit tests for the shared packet filter of an adapter.
 *
 * SPDX-License-Identifier: BSD-3-Clause
 * Copyright (c) 2026, Isak Adamssvärd and the FOSSPcap contributors
 */
#include "hwfilter.h"
#include "test_util.h"

#define P      FP_HWF_PROMISCUOUS
#define NORMAL 0x0bu /* directed, multicast, broadcast */
#define ALL    (P | FP_HWF_ALL_LOCAL)

static void
test_simple(void)
{
    fp_hwfilter f;

    fp_hwf_init(&f);
    CHECK(!f.known && !f.sift && f.users == 0 && !f.active);
    f.active = 1;

    /* A capture comes and goes; the drivers above keep their filter. */
    fp_hwf_learn(&f, NORMAL);
    CHECK(f.known && !f.sift);
    f.users = 1;
    CHECK_EQ(fp_hwf_prepare(&f, f.above), NORMAL | P);
    CHECK(f.sift); /* before the adapter has been told */
    fp_hwf_commit(&f, 1);
    CHECK(f.sift);
    CHECK_EQ(f.above, NORMAL);

    /* Meanwhile a driver above changes its filter. */
    CHECK_EQ(fp_hwf_prepare(&f, NORMAL | 4), NORMAL | 4 | P);
    CHECK(f.sift);
    fp_hwf_commit(&f, 1);
    CHECK_EQ(f.above, NORMAL | 4);

    f.users = 0;
    CHECK_EQ(fp_hwf_prepare(&f, f.above), NORMAL | 4);
    CHECK(f.sift); /* until the adapter has complied */
    fp_hwf_commit(&f, 1);
    CHECK(!f.sift);
    CHECK_EQ(f.card, NORMAL | 4);
}

/* The adapter gets its own filter back whenever the driver is paused. */
static void
test_pause(void)
{
    fp_hwfilter f;

    fp_hwf_init(&f);
    fp_hwf_learn(&f, NORMAL);

    /* A capture that comes while paused is heeded afterwards. */
    f.users = 1;
    CHECK_EQ(fp_hwf_prepare(&f, f.above), NORMAL);
    fp_hwf_commit(&f, 1);
    CHECK(!f.sift);
    f.active = 1;
    CHECK_EQ(fp_hwf_prepare(&f, f.above), NORMAL | P);
    fp_hwf_commit(&f, 1);
    CHECK(f.sift);

    f.active = 0;
    CHECK_EQ(fp_hwf_prepare(&f, f.above), NORMAL);
    CHECK(f.sift);
    fp_hwf_commit(&f, 1);
    CHECK(!f.sift);
    CHECK_EQ(f.card, NORMAL);
    CHECK_EQ(f.users, 1);

    /* A driver above sets its filter meanwhile. */
    CHECK_EQ(fp_hwf_prepare(&f, NORMAL | 4), NORMAL | 4);
    fp_hwf_commit(&f, 1);
    f.active = 1;
    CHECK_EQ(fp_hwf_prepare(&f, f.above), NORMAL | 4 | P);
}

/* A driver above that also wants what this computer sends to others. */
static void
test_all_local(void)
{
    fp_hwfilter f;

    fp_hwf_init(&f);
    f.active = 1;
    fp_hwf_learn(&f, NORMAL | FP_HWF_ALL_LOCAL);
    f.users = 1;
    CHECK_EQ(fp_hwf_prepare(&f, f.above), NORMAL | FP_HWF_ALL_LOCAL | P);
    CHECK(!f.sift);
    fp_hwf_commit(&f, 1);
    CHECK(!f.sift);
    (void)fp_hwf_prepare(&f, NORMAL);
    CHECK(!f.sift);
    fp_hwf_commit(&f, 1);
    CHECK(f.sift);
}

static void
test_driver_above_is_promiscuous(void)
{
    fp_hwfilter f;

    /* A virtual switch gets everything, whatever captures do. */
    fp_hwf_init(&f);
    f.active = 1;
    fp_hwf_learn(&f, P);
    f.users = 1;
    CHECK_EQ(fp_hwf_prepare(&f, f.above), P);
    CHECK(!f.sift);
    fp_hwf_commit(&f, 1);
    CHECK(!f.sift);

    /* It stops being promiscuous: only sift once that is certain. */
    CHECK_EQ(fp_hwf_prepare(&f, NORMAL), NORMAL | P);
    CHECK(!f.sift);
    fp_hwf_commit(&f, 1);
    CHECK(f.sift);

    /* It becomes promiscuous again: stop sifting before the first packet. */
    CHECK_EQ(fp_hwf_prepare(&f, P), P);
    CHECK(!f.sift);
    fp_hwf_commit(&f, 0);
    CHECK(f.sift); /* the adapter refused, so the old filter still holds */
}

static void
test_failures(void)
{
    fp_hwfilter f;

    /* The adapter does not support it. */
    fp_hwf_init(&f);
    f.active = 1;
    fp_hwf_learn(&f, NORMAL);
    f.users = 1;
    (void)fp_hwf_prepare(&f, f.above);
    fp_hwf_commit(&f, 0);
    CHECK(!f.sift);
    CHECK_EQ(f.card, NORMAL);
    f.users = 0;

    /* It does not let go: keep sifting. */
    f.users = 1;
    (void)fp_hwf_prepare(&f, f.above);
    fp_hwf_commit(&f, 1);
    f.users = 0;
    (void)fp_hwf_prepare(&f, f.above);
    fp_hwf_commit(&f, 0);
    CHECK(f.sift);
    CHECK_EQ(f.card, NORMAL | P);

    /* In doubt, nothing is sifted out. */
    fp_hwf_init(&f);
    f.active = 1;
    f.users = 1;
    CHECK_EQ(fp_hwf_prepare(&f, NORMAL), NORMAL | P);
    CHECK(!f.sift);
    fp_hwf_commit(&f, 0);
    CHECK(!f.sift);

    /* Nothing is known until a set from above has succeeded. */
    fp_hwf_init(&f);
    CHECK_EQ(fp_hwf_prepare(&f, NORMAL), NORMAL);
    CHECK(!f.sift);
    fp_hwf_commit(&f, 0);
    CHECK(!f.known);
    (void)fp_hwf_prepare(&f, NORMAL);
    fp_hwf_commit(&f, 1);
    CHECK(f.known && !f.sift);
    CHECK_EQ(f.above, NORMAL);
}

/* Random changes against a simulated adapter that sometimes refuses. */
static void
test_random(void)
{
    fp_hwfilter f;
    uint32_t card, above, users, want, told;
    int known, active, ok, round, i;

    for (round = 0; round < 2000; round++) {
        fp_hwf_init(&f);
        card = above = fp_rnd() & 0xbf;
        users = 0;
        known = 0;
        active = 0;
        if (fp_rnd_below(4) != 0) {
            fp_hwf_learn(&f, card);
            known = 1;
        }
        for (i = 0; i < 40; i++) {
            want = above;
            if (fp_rnd_below(4) == 0)
                f.active = active = !active;
            if (known && fp_rnd_below(2) != 0) {
                if (users != 0 && fp_rnd_below(2) != 0)
                    users--;
                else
                    users++;
                f.users = users;
            } else {
                want = fp_rnd() & 0xbf;
            }
            told = fp_hwf_prepare(&f, want);
            CHECK_EQ(told, want | (users != 0 && active ? P : 0));

            /* While it is undecided what the drivers above get, they get all. */
            if (((above | want) & ALL) != 0 || !known)
                CHECK(!f.sift);
            /* An excess in either state of the adapter is sifted out. */
            else if (((card | told) & P) != 0)
                CHECK(f.sift);
            else
                CHECK(!f.sift);

            ok = fp_rnd_below(8) != 0;
            fp_hwf_commit(&f, ok);
            if (ok) {
                card = told;
                above = want;
                known = 1;
            }
            CHECK_EQ(f.known, known);
            CHECK(!known || (f.card == card && f.above == above));
            CHECK_EQ(f.sift, known && (card & P) != 0 && (above & ALL) == 0);
        }
    }
}

static void
test_foreign(void)
{
    static const uint8_t own[6] = {0x02, 1, 2, 3, 4, 5};
    static const uint8_t all[6] = {0xff, 0xff, 0xff, 0xff, 0xff, 0xff};
    uint8_t dst[6];
    int i;

    CHECK(!fp_hwf_is_foreign(own, own));
    CHECK(!fp_hwf_is_foreign(all, own));
    for (i = 0; i < 6; i++) {
        memcpy(dst, own, 6);
        dst[i] ^= 0x10;
        CHECK(fp_hwf_is_foreign(dst, own));
        dst[0] |= 1;
        CHECK(!fp_hwf_is_foreign(dst, own));
    }
}

int
main(void)
{
    test_simple();
    test_pause();
    test_all_local();
    test_driver_above_is_promiscuous();
    test_failures();
    test_random();
    test_foreign();
    return fp_test_result("test_hwfilter");
}
