/*
 *  Copyright (C) 2013-2026 Cisco Systems, Inc. and/or its affiliates. All rights reserved.
 *  Copyright (C) 2008-2013 Sourcefire, Inc.
 *
 *  Authors: Tomasz Kojm
 *
 *  This program is free software; you can redistribute it and/or modify
 *  it under the terms of the GNU General Public License version 2 as
 *  published by the Free Software Foundation.
 *
 *  This program is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU General Public License for more details.
 *
 *  You should have received a copy of the GNU General Public License
 *  along with this program; if not, write to the Free Software
 *  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston,
 *  MA 02110-1301, USA.
 */
#if HAVE_CONFIG_H
#include "clamav-config.h"
#endif

#include <check.h>
#include <stdio.h>
#include <string.h>
#if defined(HAVE_SYS_MMAN_H) && !defined(_WIN32)
#include <sys/mman.h>
#include <unistd.h>
#endif

// libclamav
#include "clamav.h"
#include "readdb.h"
#include "matcher.h"
#include "matcher-ac.h"
#include "matcher-bm.h"
#include "matcher-pcre.h"
#include "others.h"
#include "default.h"
#include "clamav_rust.h"

#include "checks.h"

static const struct ac_testdata_s {
    const char *data;
    const char *hexsig;
    const char *virname;
} ac_testdata[] = {
    /* IMPORTANT: ac_testdata[i].hexsig should only match ac_testdata[i].data */
    {"daaaaaaaaddbbbbbcce", "64[4-4]61616161{2}6262[3-6]65", "Test_1: anchored and ranged wildcard"},
    {"ebbbbbbbbeecccccddf", "6262(6162|6364|6265|6465){2}6363", "Test_2: multi-byte fixed alternate w/ ranged wild"},
    {"aaaabbbbcccccdddddeeee", "616161*63636363*6565", "Test_3: unbounded wildcards"},
    {"oprstuwxy", "6f??727374????7879", "Test_4: nibble wildcards"},
    {"abdcabcddabccadbbdbacb", "6463{2-3}64646162(63|64|65)6361*6462????6261{-1}6362", "Test_5: various wildcard combinations w/ alternate"},
    {"abcdefghijkabcdefghijk", "62????65666768*696a6b6162{2-3}656667[1-3]6b", "Test_6: various wildcard combinations"},
    {"abcadbabcadbabcacb", "6?6164?26?62{3}?26162?361", "Test_7: nibble and ranged wildcards"},
    /* testcase for filter bug: it was checking only first 32 chars, and last
     * maxpatlen */
    {"\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1dddddddddddddddddddd5\1\1\1\1\1\1\1\1\1\1\1\1\1", "6464646464646464646464646464646464646464(35|36)", "Test_8: filter bug"},

    /* altbyte */
    {"aabaa", "6161(62|63|64)6161", "Ac_Altstr_Test_1"}, /* control */
    {"aacaa", "6161(62|63|64)6161", "Ac_Altstr_Test_1"}, /* control */
    {"aadaa", "6161(62|63|64)6161", "Ac_Altstr_Test_1"}, /* control */

    /* alt-fstr */
    {"aabbbaa", "6161(626262|636363|646464)6161", "Ac_Altstr_Test_2"}, /* control */
    {"aacccaa", "6161(626262|636363|646464)6161", "Ac_Altstr_Test_2"}, /* control */
    {"aadddaa", "6161(626262|636363|646464)6161", "Ac_Altstr_Test_2"}, /* control */

    /* alt-vstr */
    {"aabbaa", "6161(6262|63636363|6464646464)6161", "Ac_Altstr_Test_3"},    /* control */
    {"aaccccaa", "6161(6262|63636363|6464646464)6161", "Ac_Altstr_Test_3"},  /* control */
    {"aadddddaa", "6161(6262|63636363|6464646464)6161", "Ac_Altstr_Test_3"}, /* control */

    /* alt-embed */
    {"aajjaa", "6161(6a6a|66(6767|6868)66|6969)6161", "Ac_Altstr_Test_4"},   /* control */
    {"aafggfaa", "6161(6a6a|66(6767|6868)66|6969)6161", "Ac_Altstr_Test_4"}, /* control */
    {"aafhhfaa", "6161(6a6a|66(6767|6868)66|6969)6161", "Ac_Altstr_Test_4"}, /* control */
    {"aaiiaa", "6161(6a6a|66(6767|6868)66|6969)6161", "Ac_Altstr_Test_4"},   /* control */

    {NULL, NULL, NULL}};

static const struct ac_sigopts_testdata_s {
    const char *data;
    uint32_t dlength;
    const char *hexsig;
    const char *offset;
    const uint16_t sigopts;
    const char *virname;
    const uint8_t expected_result;
} ac_sigopts_testdata[] = {
    /* nocase */
    {"aaaaa", 5, "6161616161", "*", ACPATT_OPTION_NOOPTS, "AC_Sigopts_Test_1", CL_VIRUS}, /* control */
    {"bBbBb", 5, "6262626262", "*", ACPATT_OPTION_NOOPTS, "AC_Sigopts_Test_2", CL_CLEAN}, /* nocase control */
    {"cCcCc", 5, "6363636363", "*", ACPATT_OPTION_NOCASE, "AC_Sigopts_Test_3", CL_VIRUS}, /* nocase test */

    /* fullword */
    {"ddddd&e", 7, "6464646464", "*", ACPATT_OPTION_FULLWORD, "AC_Sigopts_Test_4", CL_VIRUS},   /* fullword start */
    {"s&eeeee&e", 9, "6565656565", "*", ACPATT_OPTION_FULLWORD, "AC_Sigopts_Test_5", CL_VIRUS}, /* fullword middle */
    {"s&fffff", 7, "6666666666", "*", ACPATT_OPTION_FULLWORD, "AC_Sigopts_Test_6", CL_VIRUS},   /* fullword end */
    {"sggggg", 6, "6767676767", "*", ACPATT_OPTION_FULLWORD, "AC_Sigopts_Test_7", CL_CLEAN},    /* fullword fail start */
    {"hhhhhe", 6, "6868686868", "*", ACPATT_OPTION_FULLWORD, "AC_Sigopts_Test_8", CL_CLEAN},    /* fullword fail end */

    {"iiiii", 5, "(W)6969696969", "*", ACPATT_OPTION_NOOPTS, "AC_Sigopts_Test_9", CL_VIRUS},   /* fullword class start */
    {"jjj&jj", 6, "6a6a6a(W)6a6a", "*", ACPATT_OPTION_NOOPTS, "AC_Sigopts_Test_10", CL_VIRUS}, /* fullword class middle */
    {"kkkkk", 5, "6b6b6b6b6b(W)", "*", ACPATT_OPTION_NOOPTS, "AC_Sigopts_Test_11", CL_VIRUS},  /* fullword class end */
    {"slllll", 6, "(W)6c6c6c6c6c", "*", ACPATT_OPTION_NOOPTS, "AC_Sigopts_Test_12", CL_CLEAN}, /* fullword fail start */
    {"mmmmme", 6, "6d6d6d6d6d(W)", "*", ACPATT_OPTION_NOOPTS, "AC_Sigopts_Test_13", CL_CLEAN}, /* fullword class end */

    {"nNnNn", 5, "6e6e6e6e6e", "*", ACPATT_OPTION_NOCASE | ACPATT_OPTION_FULLWORD, "AC_Sigopts_Test_14", CL_VIRUS},  /* nocase fullword */
    {"soOoOo", 6, "6f6f6f6f6f", "*", ACPATT_OPTION_NOCASE | ACPATT_OPTION_FULLWORD, "AC_Sigopts_Test_15", CL_CLEAN}, /* nocase fullword start fail */
    {"pPpPpe", 6, "7070707070", "*", ACPATT_OPTION_NOCASE | ACPATT_OPTION_FULLWORD, "AC_Sigopts_Test_16", CL_CLEAN}, /* nocase fullword end fail */

    /* wide */
    {"q\0q\0q\0q\0q\0", 10, "7171717171", "*", ACPATT_OPTION_WIDE, "AC_Sigopts_Test_17", CL_VIRUS},                          /* control */
    {"r\0R\0r\0R\0r\0", 10, "7272727272", "*", ACPATT_OPTION_WIDE | ACPATT_OPTION_NOCASE, "AC_Sigopts_Test_18", CL_VIRUS},   /* control */
    {"s\0s\0s\0s\0s\0", 10, "7373737373", "*", ACPATT_OPTION_WIDE | ACPATT_OPTION_FULLWORD, "AC_Sigopts_Test_19", CL_VIRUS}, /* control */

    {"t\0t\0t\0t\0t\0", 10, "7474747474", "*", ACPATT_OPTION_WIDE | ACPATT_OPTION_ASCII, "AC_Sigopts_Test_20", CL_VIRUS}, /* control */

    {"u\0u\0u\0u\0u\0", 10, "7575757575", "*", ACPATT_OPTION_WIDE | ACPATT_OPTION_NOCASE | ACPATT_OPTION_FULLWORD, "AC_Sigopts_Test_21", CL_VIRUS}, /* control */
    {"v\0v\0v\0v\0v\0", 10, "7676767676", "*", ACPATT_OPTION_WIDE | ACPATT_OPTION_NOCASE | ACPATT_OPTION_ASCII, "AC_Sigopts_Test_22", CL_VIRUS},    /* control */

    {"w\0w\0w\0w\0w\0", 10, "7777777777", "*", ACPATT_OPTION_WIDE | ACPATT_OPTION_FULLWORD | ACPATT_OPTION_ASCII, "AC_Sigopts_Test_23", CL_VIRUS},                        /* control */
    {"x\0x\0x\0x\0x\0", 10, "7878787878", "*", ACPATT_OPTION_WIDE | ACPATT_OPTION_NOCASE | ACPATT_OPTION_FULLWORD | ACPATT_OPTION_ASCII, "AC_Sigopts_Test_24", CL_VIRUS}, /* control */

    {NULL, 0, NULL, NULL, ACPATT_OPTION_NOOPTS, NULL, CL_CLEAN}};

static const struct pcre_testdata_s {
    const char *data;
    const char *hexsig;
    const char *offset;
    const uint16_t sigopts;
    const char *virname;
    const uint8_t expected_result;
} pcre_testdata[] = {
    {"clamav", "/clamav/", "*", ACPATT_OPTION_NOOPTS, "Test_1: simple string", CL_VIRUS},
    {"cla:mav", "/cla:mav/", "*", ACPATT_OPTION_NOOPTS, "Test_2: embedded colon", CL_VIRUS},

    {"notbasic", "/basic/r", "0", ACPATT_OPTION_NOOPTS, "Test_3: rolling option", CL_VIRUS},
    {"nottrue", "/true/", "0", ACPATT_OPTION_NOOPTS, "Test4: rolling(off) option", CL_SUCCESS},

    {"not12345678truly", "/12345678/e", "3,8", ACPATT_OPTION_NOOPTS, "Test_5: encompass option", CL_VIRUS},
    {"not23456789truly", "/23456789/e", "4,8", ACPATT_OPTION_NOOPTS, "Test6: encompass option (low end)", CL_SUCCESS},
    {"not34567890truly", "/34567890/e", "3,7", ACPATT_OPTION_NOOPTS, "Test7: encompass option (high end)", CL_SUCCESS},

    {"notapietruly", "/apie/re", "2,2", ACPATT_OPTION_NOOPTS, "Test8: rolling encompass", CL_SUCCESS},
    {"notafigtruly", "/afig/e", "2,2", ACPATT_OPTION_NOOPTS, "Test9: rolling(off) encompass", CL_SUCCESS},
    {"notatretruly", "/atre/re", "2,6", ACPATT_OPTION_NOOPTS, "Test10: rolling encompass", CL_VIRUS},
    {"notasadtruly", "/asad/e", "2,6", ACPATT_OPTION_NOOPTS, "Test11: rolling(off) encompass", CL_VIRUS},

    {NULL, NULL, NULL, ACPATT_OPTION_NOOPTS, NULL, CL_CLEAN}};

static cli_ctx ctx;
static struct cl_scan_options options;

static fmap_t thefmap;
static const char *virname = NULL;
static void setup(void)
{
    struct cli_matcher *root;
    virname = NULL;

    memset(&thefmap, 0, sizeof(thefmap));

    memset(&ctx, 0, sizeof(ctx));
    memset(&options, 0, sizeof(struct cl_scan_options));
    ctx.options = &options;

    ctx.engine = cl_engine_new();
    ck_assert_msg(!!ctx.engine, "cl_engine_new() failed");

    ctx.dconf = ctx.engine->dconf;

    ctx.recursion_stack_size = ctx.engine->max_recursion_level;
    ctx.recursion_stack      = calloc(sizeof(cli_scan_layer_t), ctx.recursion_stack_size);
    ck_assert_msg(!!ctx.recursion_stack, "calloc() for recursion_stack failed");

    // ctx was memset, so recursion_level starts at 0.
    ctx.recursion_stack[ctx.recursion_level].fmap = &thefmap;

    ctx.fmap = ctx.recursion_stack[ctx.recursion_level].fmap;

    root = (struct cli_matcher *)MPOOL_CALLOC(ctx.engine->mempool, 1, sizeof(struct cli_matcher));
    ck_assert_msg(root != NULL, "root == NULL");
#ifdef USE_MPOOL
    root->mempool = ctx.engine->mempool;
#endif

    ctx.engine->root[0] = root;
}

static void teardown(void)
{
    cl_engine_free((struct cl_engine *)ctx.engine);
    if (ctx.recursion_stack[ctx.recursion_level].evidence) {
        evidence_free(ctx.recursion_stack[ctx.recursion_level].evidence);
    }
    free(ctx.recursion_stack);
}

START_TEST(test_ac_logical_pattern_does_not_keep_borrowed_virname)
{
    struct cli_matcher *root;
    uint32_t lsigid[2]      = {0, 0};
    char borrowed_virname[] = "Test.Logical.Signature";
    cl_error_t status;

    root = ctx.engine->root[0];
    ck_assert_msg(root != NULL, "root == NULL");

#ifdef USE_MPOOL
    root->mempool = mpool_create();
#endif
    status = cli_ac_init(root, CLI_DEFAULT_AC_MINDEPTH, CLI_DEFAULT_AC_MAXDEPTH, 1);
    ck_assert_msg(status == CL_SUCCESS, "cli_ac_init() failed");
    ck_assert_msg(root->filter != NULL, "prefilter was not initialized");

    status = cli_add_content_match_pattern(root, borrowed_virname, "deadbeef",
                                           ACPATT_OPTION_NOOPTS, 0, 0, "EOF-0", lsigid, 0);
    ck_assert_msg(status == CL_SUCCESS, "cli_add_content_match_pattern() failed");
    ck_assert_uint_eq(root->ac_patterns, 1);
    ck_assert_msg(root->ac_pattable[0]->lsigid[0] == 1,
                  "pattern was not recorded as a logical subsignature");
    ck_assert_ptr_null(root->ac_pattable[0]->virname);
}
END_TEST

START_TEST(test_ac_multipart_offsets_beyond_32_bits)
{
    static const unsigned char first[] = "abcd";
    static const unsigned char last[]  = "efgh";
    static const unsigned char absolute[] = "ijkl";
    const uint64_t position = _i == 0 ? UINT64_C(4294967292) : UINT64_C(49999999990);
    struct cli_matcher *root = ctx.engine->root[0];
    struct cli_ac_data data;
    struct cli_ac_result *result = NULL;

    root->ac_only = 1;
    ck_assert_int_eq(cli_ac_init(root, CLI_DEFAULT_AC_MINDEPTH, CLI_DEFAULT_AC_MAXDEPTH, 1), CL_SUCCESS);
    ck_assert_int_eq(cli_add_content_match_pattern(root, "Test.MultipartOffset", "61626364{2-3}65666768", 0, 0, 0, "*", NULL, 0), CL_SUCCESS);
    ck_assert_int_eq(cli_add_content_match_pattern(root, "Test.AbsoluteOffset", "696a6b6c", 0, 0, 0, "0", NULL, 0), CL_SUCCESS);
    ck_assert_int_eq(cli_ac_buildtrie(root), CL_SUCCESS);
    ck_assert_int_eq(cli_ac_initdata(&data, root->ac_partsigs, 0, 0, CLI_DEFAULT_AC_TRACKLEN), CL_SUCCESS);

    ck_assert_int_eq(cli_ac_scanbuff(absolute, sizeof(absolute) - 1, &virname, NULL, NULL, root, &data, UINT64_C(4294967296), 0, NULL, AC_SCAN_VIR, NULL), CL_CLEAN);
    ck_assert_int_eq(cli_ac_scanbuff(first, sizeof(first) - 1, &virname, NULL, NULL, root, &data, position, 0, NULL, AC_SCAN_VIR, NULL), CL_CLEAN);
    ck_assert_int_eq(cli_ac_scanbuff(last, sizeof(last) - 1, &virname, NULL, NULL, root, &data, position + 8, 0, NULL, AC_SCAN_VIR, NULL), CL_CLEAN);
    ck_assert_int_eq(cli_ac_scanbuff(last, sizeof(last) - 1, NULL, NULL, &result, root, &data, position + 6, 0, NULL, AC_SCAN_VIR, NULL), CL_CLEAN);
    ck_assert_ptr_nonnull(result);
    ck_assert_uint_eq((uint64_t)result->offset, position);
    free(result);
    cli_ac_freedata(&data);
}
END_TEST

#if defined(HAVE_SYS_MMAN_H) && defined(MAP_ANONYMOUS)
START_TEST(test_pcre_eof_position_beyond_32_bits)
{
    static const unsigned char suffix[] = "MatcherTail";
    const uint64_t file_size = UINT64_C(50000000000);
    struct cli_matcher *root = ctx.engine->root[0];
    struct cli_target_info target = {0};
    struct cli_pcre_off offsets = {0};
    struct cli_ac_result *result = NULL;
    unsigned char *buffer;
    size_t suffix_offset, last_page;
    long page_size;

    if (file_size > SIZE_MAX)
        return;

    buffer = mmap(NULL, (size_t)file_size, PROT_READ,
                  MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    ck_assert_ptr_ne(buffer, MAP_FAILED);

    page_size = sysconf(_SC_PAGESIZE);
    ck_assert_int_gt(page_size, 0);
    suffix_offset = (size_t)file_size - (sizeof(suffix) - 1);
    last_page     = suffix_offset - suffix_offset % (size_t)page_size;
    ck_assert_int_eq(mprotect(buffer + last_page, (size_t)file_size - last_page, PROT_READ | PROT_WRITE), 0);

    target.fsize = file_size;
    memcpy(buffer + suffix_offset, suffix, sizeof(suffix) - 1);
    ck_assert_int_eq(readdb_parse_ldb_subsignature(root, "Test.RegexTail", PCRE_BYPASS "/MatcherTail$/", "EOF-11", NULL, 0, 0, 0, NULL), CL_SUCCESS);
    ck_assert_int_eq(cli_pcre_build(root, CLI_DEFAULT_PCRE_MATCH_LIMIT, CLI_DEFAULT_PCRE_RECMATCH_LIMIT, NULL), CL_SUCCESS);
    ck_assert_int_eq(cli_pcre_recaloff(root, &offsets, &target, NULL), CL_SUCCESS);
    ck_assert_int_eq(cli_pcre_scanbuf(buffer, (size_t)file_size, NULL, &result, root, NULL, &offsets, NULL), CL_SUCCESS);
    ck_assert_ptr_nonnull(result);
    ck_assert_uint_eq((uint64_t)result->offset, file_size - (sizeof(suffix) - 1));

    free(result);
    cli_pcre_freeoff(&offsets);
    ck_assert_int_eq(munmap(buffer, (size_t)file_size), 0);
}
END_TEST
#endif

START_TEST(test_large_file_mode_is_explicit_and_survives_settings_copy)
{
    const uint64_t size = UINT64_C(50) * 1024 * 1024 * 1024;
    struct cl_engine *engine = (struct cl_engine *)ctx.engine;
    struct cl_engine *copy = cl_engine_new();
    struct cl_settings *settings;

    ck_assert_ptr_nonnull(copy);
    ck_assert_int_eq(cl_engine_get_num(engine, CL_ENGINE_LARGE_FILES, NULL), 0);
    ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_MAX_FILESIZE, size), CL_SUCCESS);
    ck_assert_uint_eq(cl_engine_get_num(engine, CL_ENGINE_MAX_FILESIZE, NULL), INT_MAX - 2);
#if defined(C_LINUX) || defined(C_DARWIN)
    if (sizeof(size_t) >= 8 && sizeof(off_t) >= 8) {
        ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_LARGE_FILES, 1), CL_SUCCESS);
        ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_MAX_FILESIZE, size), CL_SUCCESS);
        ck_assert_uint_eq(cl_engine_get_num(engine, CL_ENGINE_MAX_FILESIZE, NULL), size);
        ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_MAX_FILESIZE, size + 1), CL_EARG);
        settings = cl_engine_settings_copy(engine);
        ck_assert_ptr_nonnull(settings);
        ck_assert_int_eq(cl_engine_settings_apply(copy, settings), CL_SUCCESS);
        ck_assert_int_eq(cl_engine_get_num(copy, CL_ENGINE_LARGE_FILES, NULL), 1);
        ck_assert_uint_eq(cl_engine_get_num(copy, CL_ENGINE_MAX_FILESIZE, NULL), size);
        ck_assert_int_eq(cl_engine_settings_free(settings), CL_SUCCESS);
        ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_LARGE_FILES, 0), CL_SUCCESS);
        ck_assert_uint_eq(cl_engine_get_num(engine, CL_ENGINE_MAX_FILESIZE, NULL), INT_MAX - 2);
    }
#endif
    cl_engine_free(copy);
}
END_TEST

START_TEST(test_engine_settings_preserve_certificate_directory)
{
    struct cl_engine *copy = cl_engine_new();
    struct cl_settings *settings;
    int error;

    ck_assert_ptr_nonnull(copy);
    ck_assert_int_eq(cl_engine_set_str((struct cl_engine *)ctx.engine, CL_ENGINE_CVDCERTSDIR, "test-certificates"), CL_SUCCESS);
    settings = cl_engine_settings_copy(ctx.engine);
    ck_assert_ptr_nonnull(settings);
    ck_assert_int_eq(cl_engine_settings_apply(copy, settings), CL_SUCCESS);
    ck_assert_int_eq(cl_engine_settings_free(settings), CL_SUCCESS);
    ck_assert_str_eq(cl_engine_get_str(copy, CL_ENGINE_CVDCERTSDIR, &error), "test-certificates");
    ck_assert_int_eq(error, CL_SUCCESS);
    cl_engine_free(copy);
}
END_TEST

static cl_error_t count_pre_scan(int fd, const char *type, void *context)
{
    (void)fd;
    (void)type;
    (*(unsigned int *)context)++;
    return CL_SUCCESS;
}

START_TEST(test_strict_scans_do_not_reuse_permissive_cache)
{
    const unsigned char bytes[64] = {0};
    struct cl_engine *engine = (struct cl_engine *)ctx.engine;
    struct cli_matcher *root = engine->root[0];
    struct cl_scan_options options = {0};
    cl_verdict_t verdict;
    const char *alert;
    uint64_t scanned;
    unsigned int calls = 0, i;
    cl_fmap_t *map;

    root->ac_only = 1;
    ck_assert_int_eq(cli_ac_init(root, CLI_DEFAULT_AC_MINDEPTH, CLI_DEFAULT_AC_MAXDEPTH, 1), CL_SUCCESS);
    ck_assert_int_eq(cli_add_content_match_pattern(root, "Test.CacheControl", "deadbeef", 0, 0, 0, "*", NULL, 0), CL_SUCCESS);
    ck_assert_int_eq(cl_engine_compile(engine), CL_SUCCESS);
    ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_DISABLE_CACHE, 0), CL_SUCCESS);
    ck_assert_ptr_nonnull(engine->cache);
    cl_engine_set_clcb_pre_scan(engine, count_pre_scan);
    options.parse = CL_SCAN_PARSE_ARCHIVE;
    map = cl_fmap_open_memory(bytes, sizeof(bytes));
    ck_assert_ptr_nonnull(map);

    for (i = 0; i < 4; i++) {
        options.general = i == 2 ? CL_SCAN_GENERAL_STRICT_COVERAGE : 0;
        if (i == 3) {
#if defined(C_LINUX) || defined(C_DARWIN)
            if (sizeof(size_t) < 8 || sizeof(off_t) < 8)
                break;
            ck_assert_int_eq(cl_engine_set_num(engine, CL_ENGINE_LARGE_FILES, 1), CL_SUCCESS);
#else
            break;
#endif
        }
        ck_assert_int_eq(cl_scanmap_ex(map, NULL, &verdict, &alert, &scanned, engine, &options,
                                      &calls, NULL, NULL, NULL, NULL, NULL), CL_SUCCESS);
        ck_assert_int_eq(verdict, CL_VERDICT_NOTHING_FOUND);
        if (i == 1) {
            ck_assert_uint_eq(calls, 1);
            ck_assert_uint_eq(scanned, 0);
        } else {
            ck_assert_uint_eq(calls, i ? i : 1);
            ck_assert(scanned >= sizeof(bytes));
        }
    }
    options.parse = 0;
    options.general = CL_SCAN_GENERAL_STRICT_COVERAGE;
    ck_assert_int_eq(cl_scanmap_ex(map, NULL, &verdict, &alert, &scanned, engine, &options,
                                  &calls, NULL, NULL, NULL, NULL, NULL), CL_SUCCESS);
    ck_assert_uint_eq(scanned, sizeof(bytes));
    cl_fmap_close(map);
}
END_TEST

START_TEST(test_signature_offset_operands_reject_overflow)
{
    const char *invalid[] = {"4294967344", "48,4294967296", "EOF-4294967296",
                            "EP+4294967296", "S4294967296+1", "SL+4294967296",
                            "4294967293,1", "4294967294", "99999999999999999999"};
    uint32_t data[4], minimum, maximum;
    unsigned int i;
    for (i = 0; i < sizeof(invalid) / sizeof(invalid[0]); i++)
        ck_assert_int_eq(cli_caloff(invalid[i], NULL, TARGET_PE, data, &minimum, &maximum), CL_EMALFDB);
    ck_assert_int_eq(cli_caloff("EOF-4294967295", NULL, TARGET_PE, data, &minimum, &maximum), CL_SUCCESS);
    ck_assert_uint_eq(data[1], UINT32_MAX);
}
END_TEST

START_TEST(test_buffer_matcher_does_not_wrap_absolute_offsets)
{
    const unsigned char buffer[] = {0xde, 0xad, 0xbe, 0xef};
    const uint64_t position = UINT64_C(4294967344);
    struct cli_matcher *root = ctx.engine->root[0];
    cl_fmap_t *map;

    if (SIZE_MAX <= UINT32_MAX)
        return;
    root->ac_only = 1;
    ck_assert_int_eq(cli_ac_init(root, CLI_DEFAULT_AC_MINDEPTH, CLI_DEFAULT_AC_MAXDEPTH, 1), CL_SUCCESS);
    ck_assert_int_eq(cli_add_content_match_pattern(root, "Test.WideBuffer", "deadbeef", 0, 0, 0, "48", NULL, 0), CL_SUCCESS);
    ck_assert_int_eq(cli_ac_buildtrie(root), CL_SUCCESS);
    map = cl_fmap_open_memory(buffer, sizeof(buffer));
    ck_assert_ptr_nonnull(map);
    ctx.fmap = map;
    ctx.recursion_stack[ctx.recursion_level].fmap = map;
    ck_assert_int_eq(cli_scan_buff(buffer, sizeof(buffer), position, &ctx, CL_TYPE_ANY, NULL), CL_SUCCESS);
    ck_assert_int_eq(cli_scan_buff(buffer, sizeof(buffer), (uint32_t)position, &ctx, CL_TYPE_ANY, NULL), CL_VIRUS);
    cl_fmap_close(map);
    ctx.fmap = &thefmap;
    ctx.recursion_stack[ctx.recursion_level].fmap = &thefmap;
}
END_TEST

START_TEST(test_logical_match_counts_beyond_32_bits)
{
    struct cli_ac_data data;
    const char *expression = "0>4294967295";
    const char *sum = "(0|1)>4294967295";
    uint64_t count = 0, ids = 0;

    ck_assert_int_eq(cli_ac_initdata(&data, 0, 1, 0, CLI_DEFAULT_AC_TRACKLEN), CL_SUCCESS);
    data.lsigcnt[0][0] = UINT32_MAX;
    lsig_increment_subsig_match(&data, 0, 0);
    ck_assert_uint_eq(data.lsigcnt[0][0], (uint64_t)UINT32_MAX + 1);
    ck_assert_int_eq(cli_ac_chklsig(expression, expression + strlen(expression), data.lsigcnt[0], &count, &ids, 0), 1);
    ck_assert_uint_eq(count, (uint64_t)UINT32_MAX + 1);
    ck_assert_uint_eq(ids, 1);

    data.lsigcnt[0][0] = UINT32_MAX;
    data.lsigcnt[0][1] = 1;
    count = ids = 0;
    ck_assert_int_eq(cli_ac_chklsig(sum, sum + strlen(sum), data.lsigcnt[0], &count, &ids, 0), 1);
    ck_assert_uint_eq(count, (uint64_t)UINT32_MAX + 1);
    cli_ac_freedata(&data);
}
END_TEST

START_TEST(test_ac_scanbuff)
{
    struct cli_ac_data mdata;
    struct cli_matcher *root;
    unsigned int i;
    int ret;

    root = ctx.engine->root[0];
    ck_assert_msg(root != NULL, "root == NULL");
    root->ac_only = 1;

#ifdef USE_MPOOL
    root->mempool = mpool_create();
#endif
    ret = cli_ac_init(root, CLI_DEFAULT_AC_MINDEPTH, CLI_DEFAULT_AC_MAXDEPTH, 1);
    ck_assert_msg(ret == CL_SUCCESS, "cli_ac_init() failed");

    for (i = 0; ac_testdata[i].data; i++) {
        ret = cli_add_content_match_pattern(root, ac_testdata[i].virname, ac_testdata[i].hexsig, 0, 0, 0, "*", NULL, 0);
        ck_assert_msg(ret == CL_SUCCESS, "cli_add_content_match_pattern failed");
    }

    ret = cli_ac_buildtrie(root);
    ck_assert_msg(ret == CL_SUCCESS, "cli_ac_buildtrie() failed");

    ret = cli_ac_initdata(&mdata, root->ac_partsigs, 0, 0, CLI_DEFAULT_AC_TRACKLEN);
    ck_assert_msg(ret == CL_SUCCESS, "cli_ac_initdata() failed");

    ctx.options->general &= ~CL_SCAN_GENERAL_ALLMATCHES; /* make sure all-match is disabled */
    for (i = 0; ac_testdata[i].data; i++) {
        ret = cli_ac_scanbuff((const unsigned char *)ac_testdata[i].data, strlen(ac_testdata[i].data), &virname, NULL, NULL, root, &mdata, 0, 0, NULL, AC_SCAN_VIR, NULL);
        ck_assert_msg(ret == CL_VIRUS, "cli_ac_scanbuff() failed for %s", ac_testdata[i].virname);
        ck_assert_msg(!strncmp(virname, ac_testdata[i].virname, strlen(ac_testdata[i].virname)), "Dataset %u matched with %s", i, virname);

        ret = cli_scan_buff((const unsigned char *)ac_testdata[i].data, strlen(ac_testdata[i].data), 0, &ctx, 0, NULL);
        ck_assert_msg(ret == CL_VIRUS, "cli_scan_buff() failed for %s", ac_testdata[i].virname);
        ck_assert_msg(!strncmp(virname, ac_testdata[i].virname, strlen(ac_testdata[i].virname)), "Dataset %u matched with %s", i, virname);
    }

    cli_ac_freedata(&mdata);
}
END_TEST

START_TEST(test_ac_repeated_prefix_does_not_shift_to_repeated_window)
{
    static const unsigned char data[] = {0xff, 0xff, 0xff, 0x00, 0x00, 0x00};
    struct cli_ac_data mdata;
    struct cli_ac_patt *pattern;
    struct cli_matcher *root;
    cl_error_t status;

    root = ctx.engine->root[0];
    ck_assert_msg(root != NULL, "root == NULL");
    root->ac_only = 1;

#ifdef USE_MPOOL
    root->mempool = mpool_create();
#endif
    status = cli_ac_init(root, CLI_DEFAULT_AC_MINDEPTH, CLI_DEFAULT_AC_MAXDEPTH, 1);
    ck_assert_msg(status == CL_SUCCESS, "cli_ac_init() failed");

    status = cli_add_content_match_pattern(root, "RepeatedPrefixTransition", "ffffff000000", 0, 0, 0, "*", NULL, 0);
    ck_assert_msg(status == CL_SUCCESS, "cli_add_content_match_pattern failed");
    ck_assert_uint_eq(root->ac_patterns, 1);

    pattern = root->ac_pattable[0];
    ck_assert_ptr_nonnull(pattern);
    ck_assert_uint_eq(pattern->prefix_length[0], 2);
    ck_assert_uint_eq(pattern->depth, CLI_DEFAULT_AC_MAXDEPTH);
    ck_assert_uint_eq(pattern->pattern[0] & 0xff, 0xff);
    ck_assert_uint_eq(pattern->pattern[1] & 0xff, 0x00);
    ck_assert_uint_eq(pattern->pattern[2] & 0xff, 0x00);

    status = cli_ac_buildtrie(root);
    ck_assert_msg(status == CL_SUCCESS, "cli_ac_buildtrie() failed");
    status = cli_ac_initdata(&mdata, root->ac_partsigs, 0, 0, CLI_DEFAULT_AC_TRACKLEN);
    ck_assert_msg(status == CL_SUCCESS, "cli_ac_initdata() failed");

    status = cli_ac_scanbuff(data, sizeof(data), &virname, NULL, NULL, root, &mdata, 0, 0, NULL, AC_SCAN_VIR, NULL);
    ck_assert_msg(status == CL_VIRUS, "cli_ac_scanbuff() failed");
    ck_assert_msg(!strncmp(virname, "RepeatedPrefixTransition", strlen("RepeatedPrefixTransition")), "Incorrect signature matched in cli_ac_scanbuff()\n");

    cli_ac_freedata(&mdata);
}
END_TEST

START_TEST(test_ac_native_hex_negation_representation)
{
    struct cli_ac_patt *pattern;
    struct cli_matcher *root;
    const uint16_t *tokens;
    int ret;

    root = ctx.engine->root[0];
    ck_assert_msg(root != NULL, "root == NULL");
    root->ac_only = 1;

#ifdef USE_MPOOL
    root->mempool = mpool_create();
#endif
    ret = cli_ac_init(root, CLI_DEFAULT_AC_MINDEPTH, CLI_DEFAULT_AC_MAXDEPTH, 1);
    ck_assert_msg(ret == CL_SUCCESS, "cli_ac_init() failed");

    ret = cli_add_content_match_pattern(
        root,
        "Native_Hex_Negation",
        "4141~00~?0~0?4242",
        0,
        0,
        0,
        "*",
        NULL,
        0);
    ck_assert_msg(ret == CL_SUCCESS, "cli_add_content_match_pattern failed");
    ck_assert_uint_eq(root->ac_patterns, 1);

    pattern = root->ac_pattable[0];
    tokens  = pattern->prefix ? pattern->prefix : pattern->pattern;

    /*
     * Each negation must remain one matcher unit and must not allocate the
     * special-alternate representation used by !(...).
     */
    ck_assert_uint_eq(pattern->prefix_length[0] + pattern->length[0], 7);
    ck_assert_uint_eq(pattern->special, 0);
    ck_assert_ptr_null(pattern->special_table);
    ck_assert_uint_eq(tokens[2] & CLI_MATCH_METADATA, CLI_MATCH_NOT_BYTE);
    ck_assert_uint_eq(tokens[3] & CLI_MATCH_METADATA, CLI_MATCH_NOT_NIBBLE_LOW);
    ck_assert_uint_eq(tokens[4] & CLI_MATCH_METADATA, CLI_MATCH_NOT_NIBBLE_HIGH);
}
END_TEST

START_TEST(test_ac_scanbuff_allscan)
{
    struct cli_ac_data mdata;
    struct cli_matcher *root;
    unsigned int i;
    int ret;

    root = ctx.engine->root[0];
    ck_assert_msg(root != NULL, "root == NULL");
    root->ac_only = 1;

#ifdef USE_MPOOL
    root->mempool = mpool_create();
#endif
    ret = cli_ac_init(root, CLI_DEFAULT_AC_MINDEPTH, CLI_DEFAULT_AC_MAXDEPTH, 1);
    ck_assert_msg(ret == CL_SUCCESS, "cli_ac_init() failed");

    for (i = 0; ac_testdata[i].data; i++) {
        ret = cli_add_content_match_pattern(root, ac_testdata[i].virname, ac_testdata[i].hexsig, 0, 0, 0, "*", NULL, 0);
        ck_assert_msg(ret == CL_SUCCESS, "cli_add_content_match_pattern failed");
    }

    ret = cli_ac_buildtrie(root);
    ck_assert_msg(ret == CL_SUCCESS, "cli_ac_buildtrie() failed");

    ret = cli_ac_initdata(&mdata, root->ac_partsigs, 0, 0, CLI_DEFAULT_AC_TRACKLEN);
    ck_assert_msg(ret == CL_SUCCESS, "cli_ac_initdata() failed");

    ctx.options->general |= CL_SCAN_GENERAL_ALLMATCHES; /* enable all-match */
    for (i = 0; ac_testdata[i].data; i++) {
        ret = cli_ac_scanbuff((const unsigned char *)ac_testdata[i].data, strlen(ac_testdata[i].data), &virname, NULL, NULL, root, &mdata, 0, 0, NULL, AC_SCAN_VIR, NULL);
        ck_assert_msg(ret == CL_VIRUS, "cli_ac_scanbuff() failed for %s", ac_testdata[i].virname);
        ck_assert_msg(!strncmp(virname, ac_testdata[i].virname, strlen(ac_testdata[i].virname)), "Dataset %u matched with %s", i, virname);

        ret = cli_scan_buff((const unsigned char *)ac_testdata[i].data, strlen(ac_testdata[i].data), 0, &ctx, 0, NULL);
        ck_assert_msg(ret == CL_SUCCESS, "cli_scan_buff() failed for %s", ac_testdata[i].virname);

        // phishingScan() doesn't check the number of alerts. When using CL_SCAN_GENERAL_ALLMATCHES
        // or if using `CL_SCAN_GENERAL_HEURISTIC_PRECEDENCE` and `cli_append_potentially_unwanted()`
        // we need to count the number of alerts manually to determine the verdict.
        ck_assert_msg(0 < evidence_num_alerts(ctx.this_layer_evidence), "cli_scan_buff() failed for %s", ac_testdata[i].virname);
        ck_assert_msg(!strncmp(virname, ac_testdata[i].virname, strlen(ac_testdata[i].virname)), "Dataset %u matched with %s", i, virname);
        if (evidence_num_alerts(ctx.this_layer_evidence) > 0) {
            // Reset evidence for the next scan.
            evidence_free(ctx.recursion_stack[ctx.recursion_level].evidence);
            ctx.recursion_stack[ctx.recursion_level].evidence = NULL;
            ctx.this_layer_evidence                           = NULL;
        }
    }

    cli_ac_freedata(&mdata);
}
END_TEST

START_TEST(test_ac_scanbuff_ex)
{
    struct cli_ac_data mdata;
    struct cli_matcher *root;
    unsigned int i;
    int ret;

    root = ctx.engine->root[0];
    ck_assert_msg(root != NULL, "root == NULL");
    root->ac_only = 1;

#ifdef USE_MPOOL
    root->mempool = mpool_create();
#endif
    ret = cli_ac_init(root, CLI_DEFAULT_AC_MINDEPTH, CLI_DEFAULT_AC_MAXDEPTH, 1);
    ck_assert_msg(ret == CL_SUCCESS, "[ac_ex] cli_ac_init() failed");

    for (i = 0; ac_sigopts_testdata[i].data; i++) {
        ret = cli_sigopts_handler(root, ac_sigopts_testdata[i].virname, ac_sigopts_testdata[i].hexsig, ac_sigopts_testdata[i].sigopts, 0, 0, ac_sigopts_testdata[i].offset, NULL, 0);
        ck_assert_msg(ret == CL_SUCCESS, "[ac_ex] cli_sigopts_handler() failed");
    }

    ret = cli_ac_buildtrie(root);
    ck_assert_msg(ret == CL_SUCCESS, "[ac_ex] cli_ac_buildtrie() failed");

    ret = cli_ac_initdata(&mdata, root->ac_partsigs, 0, 0, CLI_DEFAULT_AC_TRACKLEN);
    ck_assert_msg(ret == CL_SUCCESS, "[ac_ex] cli_ac_initdata() failed");

    ctx.options->general &= ~CL_SCAN_GENERAL_ALLMATCHES; /* make sure all-match is disabled */
    for (i = 0; ac_sigopts_testdata[i].data; i++) {
        ret = cli_ac_scanbuff((const unsigned char *)ac_sigopts_testdata[i].data, ac_sigopts_testdata[i].dlength, &virname, NULL, NULL, root, &mdata, 0, 0, NULL, AC_SCAN_VIR, NULL);
        ck_assert_msg(ret == ac_sigopts_testdata[i].expected_result, "[ac_ex] cli_ac_scanbuff() failed for %s (%d != %d)", ac_sigopts_testdata[i].virname, ret, ac_sigopts_testdata[i].expected_result);
        if (ac_sigopts_testdata[i].expected_result == CL_VIRUS)
            ck_assert_msg(!strncmp(virname, ac_sigopts_testdata[i].virname, strlen(ac_sigopts_testdata[i].virname)), "[ac_ex] Dataset %u matched with %s", i, virname);

        ret = cli_scan_buff((const unsigned char *)ac_sigopts_testdata[i].data, ac_sigopts_testdata[i].dlength, 0, &ctx, 0, NULL);
        ck_assert_msg(ret == ac_sigopts_testdata[i].expected_result, "[ac_ex] cli_ac_scanbuff() failed for %s (%d != %d)", ac_sigopts_testdata[i].virname, ret, ac_sigopts_testdata[i].expected_result);
    }

    cli_ac_freedata(&mdata);
}
END_TEST

START_TEST(test_ac_scanbuff_allscan_ex)
{
    struct cli_ac_data mdata;
    struct cli_matcher *root;
    unsigned int i;
    int ret;

    root = ctx.engine->root[0];
    ck_assert_msg(root != NULL, "root == NULL");
    root->ac_only = 1;

#ifdef USE_MPOOL
    root->mempool = mpool_create();
#endif
    ret = cli_ac_init(root, CLI_DEFAULT_AC_MINDEPTH, CLI_DEFAULT_AC_MAXDEPTH, 1);
    ck_assert_msg(ret == CL_SUCCESS, "[ac_ex] cli_ac_init() failed");

    for (i = 0; ac_sigopts_testdata[i].data; i++) {
        ret = cli_sigopts_handler(root, ac_sigopts_testdata[i].virname, ac_sigopts_testdata[i].hexsig, ac_sigopts_testdata[i].sigopts, 0, 0, ac_sigopts_testdata[i].offset, NULL, 0);
        ck_assert_msg(ret == CL_SUCCESS, "[ac_ex] cli_sigopts_handler() failed");
    }

    ret = cli_ac_buildtrie(root);
    ck_assert_msg(ret == CL_SUCCESS, "[ac_ex] cli_ac_buildtrie() failed");

    ret = cli_ac_initdata(&mdata, root->ac_partsigs, 0, 0, CLI_DEFAULT_AC_TRACKLEN);
    ck_assert_msg(ret == CL_SUCCESS, "[ac_ex] cli_ac_initdata() failed");

    ctx.options->general |= CL_SCAN_GENERAL_ALLMATCHES; /* enable all-match */
    for (i = 0; ac_sigopts_testdata[i].data; i++) {
        cl_error_t verdict = CL_CLEAN;

        ret = cli_ac_scanbuff((const unsigned char *)ac_sigopts_testdata[i].data, ac_sigopts_testdata[i].dlength, &virname, NULL, NULL, root, &mdata, 0, 0, NULL, AC_SCAN_VIR, NULL);
        ck_assert_msg(ret == ac_sigopts_testdata[i].expected_result, "[ac_ex] cli_ac_scanbuff() failed for %s (%d != %d)", ac_sigopts_testdata[i].virname, ret, ac_sigopts_testdata[i].expected_result);
        if (ac_sigopts_testdata[i].expected_result == CL_VIRUS)
            ck_assert_msg(!strncmp(virname, ac_sigopts_testdata[i].virname, strlen(ac_sigopts_testdata[i].virname)), "[ac_ex] Dataset %u matched with %s", i, virname);

        ret = cli_scan_buff((const unsigned char *)ac_sigopts_testdata[i].data, ac_sigopts_testdata[i].dlength, 0, &ctx, 0, NULL);
        ck_assert_msg(ret == CL_SUCCESS, "[ac_ex] cli_ac_scanbuff() failed for %s (%d != %d)", ac_sigopts_testdata[i].virname, ret, ac_sigopts_testdata[i].expected_result);

        // phishingScan() doesn't check the number of alerts. When using CL_SCAN_GENERAL_ALLMATCHES
        // or if using `CL_SCAN_GENERAL_HEURISTIC_PRECEDENCE` and `cli_append_potentially_unwanted()`
        // we need to count the number of alerts manually to determine the verdict.
        if (0 < evidence_num_alerts(ctx.this_layer_evidence)) {
            verdict = CL_VIRUS;
        }

        ck_assert_msg(verdict == ac_sigopts_testdata[i].expected_result, "[ac_ex] cli_ac_scanbuff() failed for %s (%d != %d)", ac_sigopts_testdata[i].virname, verdict, ac_sigopts_testdata[i].expected_result);
        if (evidence_num_alerts(ctx.this_layer_evidence) > 0) {
            // Reset evidence for the next scan.
            evidence_free(ctx.recursion_stack[ctx.recursion_level].evidence);
            ctx.recursion_stack[ctx.recursion_level].evidence = NULL;
            ctx.this_layer_evidence                           = NULL;
        }
    }

    cli_ac_freedata(&mdata);
}
END_TEST

START_TEST(test_bm_scanbuff)
{
    struct cli_matcher *root;
    const char *virname = NULL;
    int ret;

    root = ctx.engine->root[0];
    ck_assert_msg(root != NULL, "root == NULL");

#ifdef USE_MPOOL
    root->mempool = mpool_create();
#endif
    ret = cli_bm_init(root);
    ck_assert_msg(ret == CL_SUCCESS, "cli_bm_init() failed");

    ret = cli_add_content_match_pattern(root, "Sig1", "deadbabe", 0, 0, 0, "*", NULL, 0);
    ck_assert_msg(ret == CL_SUCCESS, "cli_add_content_match_pattern failed");
    ret = cli_add_content_match_pattern(root, "Sig2", "deadbeef", 0, 0, 0, "*", NULL, 0);
    ck_assert_msg(ret == CL_SUCCESS, "cli_add_content_match_pattern failed");
    ret = cli_add_content_match_pattern(root, "Sig3", "babedead", 0, 0, 0, "*", NULL, 0);
    ck_assert_msg(ret == CL_SUCCESS, "cli_add_content_match_pattern failed");

    ctx.options->general &= ~CL_SCAN_GENERAL_ALLMATCHES; /* make sure all-match is disabled */
    ret = cli_bm_scanbuff((const unsigned char *)"blah\xde\xad\xbe\xef", 8, &virname, NULL, root, 0, NULL, NULL, NULL);
    ck_assert_msg(ret == CL_VIRUS, "cli_bm_scanbuff() failed");
    ck_assert_msg(!strncmp(virname, "Sig2", 4), "Incorrect signature matched in cli_bm_scanbuff()\n");
}
END_TEST

START_TEST(test_bm_eof_position_beyond_32_bits)
{
    const uint64_t file_size = UINT64_C(50000000000);
    const unsigned char payload[] = {0xaa, 0xbb, 0xde, 0xad, 0xbe, 0xef};
    struct cli_target_info info = {0};
    uint64_t match_position = file_size - 4;
    struct cli_matcher *root = ctx.engine->root[0];
    struct cli_bm_off indexed = {0};
    struct cli_bm_off *offsets = NULL;
    const char *name = NULL;

    if (sizeof(info.fsize) < 8)
        return;
    info.fsize = (off_t)file_size;
    ck_assert_ptr_nonnull(root);
    root->bm_offmode = _i;
    ck_assert_int_eq(cli_bm_init(root), CL_SUCCESS);
    ck_assert_int_eq(cli_add_content_match_pattern(root, "WideEOF", "deadbeef",
                                                  0, 0, 0, "EOF-4", NULL, 0), CL_SUCCESS);

    if (_i) {
        indexed.offset = &match_position;
        indexed.offtab = &match_position;
        indexed.cnt = 1;
        offsets = &indexed;
    }
    ck_assert_int_eq(cli_bm_scanbuff(payload, sizeof(payload), &name, NULL, root,
                                   file_size - sizeof(payload), &info, offsets, NULL), CL_VIRUS);
    ck_assert_ptr_nonnull(name);

    name = NULL;
    ck_assert_int_eq(cli_bm_scanbuff(payload, sizeof(payload), &name, NULL, root,
                                   (uint32_t)(file_size - sizeof(payload)), &info, offsets, NULL), CL_CLEAN);
    ck_assert_ptr_null(name);
}
END_TEST

START_TEST(test_bm_relative_offsets_do_not_wrap)
{
    static const char *expressions[] = {"EP+64", "SL+64", "S0+64", "EP-64", "SL+64", "SE0"};
    const unsigned char payload[] = {0xde, 0xad, 0xbe, 0xef};
    struct cli_target_info info = {0};
    struct cli_exe_section section = {0};
    struct cli_matcher *root = ctx.engine->root[0];
    const uint64_t position = _i == 3 ? (uint64_t)UINT32_MAX - 31 : (uint64_t)UINT32_MAX + 48;
    const char *name = NULL;

    info.fsize = UINT64_C(50000000000);
    info.status = 1;
    info.exeinfo.ep = _i == 3 ? 32 : UINT32_MAX - 16;
    section.raw = UINT32_MAX - 16;
    section.rsz = 64;
    info.exeinfo.sections = &section;
    info.exeinfo.nsections = _i == 4 ? 0 : 1;
    root->type = TARGET_PE;
    ck_assert_int_eq(cli_bm_init(root), CL_SUCCESS);
    ck_assert_int_eq(cli_add_content_match_pattern(root, "Test.RelativeWide", "deadbeef",
                                                  0, 0, 0, expressions[_i], NULL, 0), CL_SUCCESS);
    ck_assert_int_eq(cli_bm_scanbuff(payload, sizeof(payload), &name, NULL, root,
                                   position, &info, NULL, NULL), (_i < 3 || _i == 5) ? CL_VIRUS : CL_CLEAN);
    name = NULL;
    ck_assert_int_eq(cli_bm_scanbuff(payload, sizeof(payload), &name, NULL, root,
                                   (uint32_t)position, &info, NULL, NULL), CL_CLEAN);
    ck_assert_ptr_null(name);
}
END_TEST

START_TEST(test_bm_scanbuff_allscan)
{
    struct cli_matcher *root;
    const char *virname = NULL;
    int ret;

    root = ctx.engine->root[0];
    ck_assert_msg(root != NULL, "root == NULL");

#ifdef USE_MPOOL
    root->mempool = mpool_create();
#endif
    ret = cli_bm_init(root);
    ck_assert_msg(ret == CL_SUCCESS, "cli_bm_init() failed");

    ret = cli_add_content_match_pattern(root, "Sig1", "deadbabe", 0, 0, 0, "*", NULL, 0);
    ck_assert_msg(ret == CL_SUCCESS, "cli_add_content_match_pattern failed");
    ret = cli_add_content_match_pattern(root, "Sig2", "deadbeef", 0, 0, 0, "*", NULL, 0);
    ck_assert_msg(ret == CL_SUCCESS, "cli_add_content_match_pattern failed");
    ret = cli_add_content_match_pattern(root, "Sig3", "babedead", 0, 0, 0, "*", NULL, 0);
    ck_assert_msg(ret == CL_SUCCESS, "cli_add_content_match_pattern failed");

    ctx.options->general |= CL_SCAN_GENERAL_ALLMATCHES; /* enable all-match */
    ret = cli_bm_scanbuff((const unsigned char *)"blah\xde\xad\xbe\xef", 8, &virname, NULL, root, 0, NULL, NULL, NULL);
    ck_assert_msg(ret == CL_VIRUS, "cli_bm_scanbuff() failed");
    ck_assert_msg(!strncmp(virname, "Sig2", 4), "Incorrect signature matched in cli_bm_scanbuff()\n");
}
END_TEST

START_TEST(test_pcre_scanbuff)
{
    struct cli_ac_data mdata;
    struct cli_matcher *root;
    char *hexsig;
    unsigned int i, hexlen;
    int ret;

    root = ctx.engine->root[0];
    ck_assert_msg(root != NULL, "root == NULL");

#ifdef USE_MPOOL
    root->mempool = mpool_create();
#endif
    for (i = 0; pcre_testdata[i].data; i++) {
        hexlen = strlen(PCRE_BYPASS) + strlen(pcre_testdata[i].hexsig) + 1;

        hexsig = calloc(hexlen, sizeof(char));
        ck_assert_msg(hexsig != NULL, "[pcre] failed to prepend bypass (out-of-memory)");

        strncat(hexsig, PCRE_BYPASS, hexlen);
        strncat(hexsig, pcre_testdata[i].hexsig, hexlen);

        ret = readdb_parse_ldb_subsignature(root, pcre_testdata[i].virname, hexsig, pcre_testdata[i].offset, NULL, 0, 0, 0, NULL);
        ck_assert_msg(ret == CL_SUCCESS, "[pcre] readdb_parse_ldb_subsignature failed");
        free(hexsig);
    }

    ret = cli_pcre_build(root, CLI_DEFAULT_PCRE_MATCH_LIMIT, CLI_DEFAULT_PCRE_RECMATCH_LIMIT, NULL);
    ck_assert_msg(ret == CL_SUCCESS, "[pcre] cli_pcre_build() failed");

    // recomputate offsets

    ret = cli_ac_initdata(&mdata, root->ac_partsigs, root->ac_lsigs, root->ac_reloff_num, CLI_DEFAULT_AC_TRACKLEN);
    ck_assert_msg(ret == CL_SUCCESS, "[pcre] cli_ac_initdata() failed");

    ctx.options->general &= ~CL_SCAN_GENERAL_ALLMATCHES; /* make sure all-match is disabled */
    for (i = 0; pcre_testdata[i].data; i++) {
        ret = cli_pcre_scanbuf((const unsigned char *)pcre_testdata[i].data, strlen(pcre_testdata[i].data), &virname, NULL, root, NULL, NULL, NULL);
        ck_assert_msg(ret == pcre_testdata[i].expected_result, "[pcre] cli_pcre_scanbuff() failed for %s (%d != %d)", pcre_testdata[i].virname, ret, pcre_testdata[i].expected_result);

        // we cannot check if the virname matches because we didn't load a whole logical signature, and virnames are stored in the lsig structure, now.

        ret = cli_scan_buff((const unsigned char *)pcre_testdata[i].data, strlen(pcre_testdata[i].data), 0, &ctx, 0, NULL);
        ck_assert_msg(ret == pcre_testdata[i].expected_result, "[pcre] cli_scan_buff() failed for %s", pcre_testdata[i].virname);
    }

    cli_ac_freedata(&mdata);
}
END_TEST

START_TEST(test_strict_pcre_limits_are_coverage_errors)
{
    const unsigned char subject[] = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa!";
    struct cli_matcher *root = ctx.engine->root[0];

    ck_assert_int_eq(readdb_parse_ldb_subsignature(root, "Test.RegexBudget", PCRE_BYPASS "/(a+)+$/", "*", NULL, 0, 0, 0, NULL), CL_SUCCESS);
    ck_assert_int_eq(cli_pcre_build(root, 1, CLI_DEFAULT_PCRE_RECMATCH_LIMIT, NULL), CL_SUCCESS);
    ctx.options->general |= CL_SCAN_GENERAL_STRICT_COVERAGE;
#if PCRE2_MAJOR > 10 || (PCRE2_MAJOR == 10 && PCRE2_MINOR >= 30)
    ck_assert_int_eq(cli_pcre_scanbuf(subject, sizeof(subject) - 1, NULL, NULL, root, NULL, NULL, &ctx), CL_EMAXSIZE);
#else
    ck_assert_int_eq(cli_pcre_scanbuf(subject, sizeof(subject) - 1, NULL, NULL, root, NULL, NULL, &ctx), CL_EARG);
#endif
    ctx.options->general &= ~CL_SCAN_GENERAL_STRICT_COVERAGE;
    ck_assert_int_eq(cli_pcre_scanbuf(subject, sizeof(subject) - 1, NULL, NULL, root, NULL, NULL, &ctx), CL_SUCCESS);
}
END_TEST

START_TEST(test_pcre_scanbuff_allscan)
{
    struct cli_ac_data mdata;
    struct cli_matcher *root;
    char *hexsig;
    unsigned int i, hexlen;
    int ret;

    root = ctx.engine->root[0];
    ck_assert_msg(root != NULL, "root == NULL");

#ifdef USE_MPOOL
    root->mempool = mpool_create();
#endif

    for (i = 0; pcre_testdata[i].data; i++) {
        hexlen = strlen(PCRE_BYPASS) + strlen(pcre_testdata[i].hexsig) + 1;

        hexsig = calloc(hexlen, sizeof(char));
        ck_assert_msg(hexsig != NULL, "[pcre] failed to prepend bypass (out-of-memory)");

        strncat(hexsig, PCRE_BYPASS, hexlen);
        strncat(hexsig, pcre_testdata[i].hexsig, hexlen);

        ret = readdb_parse_ldb_subsignature(root, pcre_testdata[i].virname, hexsig, pcre_testdata[i].offset, NULL, 0, 0, 1, NULL);
        ck_assert_msg(ret == CL_SUCCESS, "[pcre] readdb_parse_ldb_subsignature failed");
        free(hexsig);
    }

    ret = cli_pcre_build(root, CLI_DEFAULT_PCRE_MATCH_LIMIT, CLI_DEFAULT_PCRE_RECMATCH_LIMIT, NULL);
    ck_assert_msg(ret == CL_SUCCESS, "[pcre] cli_pcre_build() failed");

    // recomputate offsets

    ret = cli_ac_initdata(&mdata, root->ac_partsigs, root->ac_lsigs, root->ac_reloff_num, CLI_DEFAULT_AC_TRACKLEN);
    ck_assert_msg(ret == CL_SUCCESS, "[pcre] cli_ac_initdata() failed");

    ctx.options->general |= CL_SCAN_GENERAL_ALLMATCHES; /* enable all-match */
    for (i = 0; pcre_testdata[i].data; i++) {
        cl_error_t verdict = CL_CLEAN;

        ret = cli_pcre_scanbuf((const unsigned char *)pcre_testdata[i].data, strlen(pcre_testdata[i].data), &virname, NULL, root, NULL, NULL, NULL);
        ck_assert_msg(ret == pcre_testdata[i].expected_result, "[pcre] cli_pcre_scanbuff() failed for %s (%d != %d)", pcre_testdata[i].virname, ret, pcre_testdata[i].expected_result);

        // we cannot check if the virname matches because we didn't load a whole logical signature, and virnames are stored in the lsig structure, now.

        ret = cli_scan_buff((const unsigned char *)pcre_testdata[i].data, strlen(pcre_testdata[i].data), 0, &ctx, 0, NULL);

        // cli_scan_buff() doesn't check the number of alerts. When using CL_SCAN_GENERAL_ALLMATCHES
        // or if using `CL_SCAN_GENERAL_HEURISTIC_PRECEDENCE` and `cli_append_potentially_unwanted()`
        // we need to count the number of alerts manually to determine the verdict.
        if (0 < evidence_num_alerts(ctx.this_layer_evidence)) {
            verdict = CL_VIRUS;
        }

        ck_assert_msg(verdict == pcre_testdata[i].expected_result, "[pcre] cli_scan_buff() failed for %s", pcre_testdata[i].virname);
        /* num_virus field add to test case struct */
        if (evidence_num_alerts(ctx.this_layer_evidence) > 0) {
            // Reset evidence for the next scan.
            evidence_free(ctx.recursion_stack[ctx.recursion_level].evidence);
            ctx.recursion_stack[ctx.recursion_level].evidence = NULL;
            ctx.this_layer_evidence                           = NULL;
        }
    }

    cli_ac_freedata(&mdata);
}
END_TEST

START_TEST(test_hash_matcher_exact_size_does_not_narrow_file_length)
{
    const uint8_t digest[SHA256_HASH_SIZE] = {0x42};
    const uint32_t exact_size              = 17;
    const uint64_t large_size              = (uint64_t)UINT32_MAX + 1 + exact_size;
    const char *name                       = NULL;
    const char signature_label[]           = "Test.ExactSize";
    char *signature_name                   = MPOOL_CALLOC(ctx.engine->mempool, 1, sizeof(signature_label));

    ck_assert_ptr_nonnull(signature_name);
    memcpy(signature_name, signature_label, sizeof(signature_label));

    ck_assert_int_eq(hm_addhash_bin((struct cl_engine *)ctx.engine, HASH_PURPOSE_WHOLE_FILE_DETECT,
                                  digest, CLI_HASH_SHA2_256, exact_size, signature_name),
                     CL_SUCCESS);
    ck_assert(cli_hm_have_size(ctx.engine->hm_hdb, CLI_HASH_SHA2_256, exact_size));
    ck_assert_int_eq(cli_hm_scan(digest, exact_size, &name, ctx.engine->hm_hdb, CLI_HASH_SHA2_256), CL_VIRUS);
    ck_assert_str_eq(name, "Test.ExactSize");

    ck_assert(!cli_hm_have_size(ctx.engine->hm_hdb, CLI_HASH_SHA2_256, large_size));
    ck_assert_int_eq(cli_hm_scan(digest, large_size, NULL, ctx.engine->hm_hdb, CLI_HASH_SHA2_256), CL_CLEAN);
}
END_TEST

static const void *matcher_unreadable_map(fmap_t *map, size_t at, size_t length, int lock)
{
    (void)map;
    (void)at;
    (void)length;
    (void)lock;
    return NULL;
}

#if defined(C_LINUX) || defined(C_DARWIN)
static const void *matcher_snapshot_partial_read(fmap_t *map, size_t at, size_t length, int lock)
{
    (void)length;
    (void)lock;
    return at == 0 ? map->data : NULL;
}

/* A deterministic subject supplied through the same bounded read interface
 * used by file-backed fmaps. The optional large run exercises real snapshot
 * writes and a 64-bit PCRE result without a second input copy on disk. */
static const void *matcher_snapshot_generated_subject(fmap_t *map, size_t at, size_t length, int lock)
{
    unsigned char *buffer = (unsigned char *)map->data;
    (void)lock;
    if (length > 1024 * 1024 || at > map->len || length > map->len - at)
        return NULL;
    memset(buffer, 0, length);
    if (at + length == map->len && length >= 4)
        memcpy(buffer + length - 4, "TAIL", 4);
    return buffer;
}

START_TEST(test_pcre_disk_snapshot_preserves_offsets_and_errors)
{
    const size_t length = getenv("CLAMAV_TEST_PCRE_50GB") ? UINT64_C(50000000000) : 8 * 1024 * 1024 + 4;
    unsigned char *buffer = calloc(1024 * 1024, 1);
    struct cli_matcher *root = ctx.engine->root[0];
    struct cli_target_info target = {0};
    struct cli_pcre_off offsets = {0};
    struct cli_ac_result *result = NULL;
    fmap_t source = {0};
    cl_fmap_t *map = &source;

    ck_assert_ptr_nonnull(buffer);
    target.fsize = length;
    map->data = buffer;
    map->len = length;
    map->need = matcher_snapshot_generated_subject;
    ck_assert_int_eq(readdb_parse_ldb_subsignature(root, "Test.SnapshotTail", PCRE_BYPASS "/TAIL$/", "EOF-4", NULL, 0, 0, 0, NULL), CL_SUCCESS);
    ck_assert_int_eq(cli_pcre_build(root, CLI_DEFAULT_PCRE_MATCH_LIMIT, CLI_DEFAULT_PCRE_RECMATCH_LIMIT, NULL), CL_SUCCESS);
    ck_assert_int_eq(cli_pcre_recaloff(root, &offsets, &target, NULL), CL_SUCCESS);
    ck_assert_int_eq(cli_pcre_scan_fmap(map, NULL, &result, root, NULL, &offsets, NULL), CL_SUCCESS);
    ck_assert_ptr_nonnull(result);
    ck_assert_uint_eq(result->offset, length - 4);
    if (getenv("CLAMAV_TEST_PCRE_50GB")) {
        printf("PCRE disk subject verified: length=%zu match_offset=" STDu64 "\n", length, (uint64_t)result->offset);
        fflush(stdout);
    }
    free(result);

    map->need = matcher_snapshot_partial_read;
    ck_assert_int_eq(cli_pcre_scan_fmap(map, NULL, NULL, root, NULL, &offsets, NULL), CL_EREAD);
    root->pcre_metatable[0]->flags |= CLI_PCRE_DISABLED;
    ck_assert_int_eq(cli_pcre_scan_fmap(map, NULL, NULL, root, NULL, &offsets, NULL), CL_SUCCESS);
    cli_pcre_freeoff(&offsets);
    free(buffer);
}
END_TEST
#endif

START_TEST(test_fmap_matcher_preserves_coverage_errors)
{
    static const unsigned char buffer[] = "A harmless scan control with a regex";
    struct cli_matcher *root = ctx.engine->root[0];
    cl_fmap_t *map = cl_fmap_open_memory(buffer, sizeof(buffer));
    uint64_t scanned = 0;

    ck_assert_ptr_nonnull(map);
    root->ac_only = 1;
    ck_assert_int_eq(cli_ac_init(root, CLI_DEFAULT_AC_MINDEPTH, CLI_DEFAULT_AC_MAXDEPTH, 1), CL_SUCCESS);
    ck_assert_int_eq(cli_add_content_match_pattern(root, "Test.Coverage", "6162636465666768", 0, 0, 0, "*", NULL, 0), CL_SUCCESS);
    ck_assert_int_eq(readdb_parse_ldb_subsignature(root, "Test.RegexCoverage", PCRE_BYPASS "/control/", "*", NULL, 0, 0, 0, NULL), CL_SUCCESS);
    ck_assert_int_eq(cli_ac_buildtrie(root), CL_SUCCESS);
    ck_assert_int_eq(cli_pcre_build(root, CLI_DEFAULT_PCRE_MATCH_LIMIT, CLI_DEFAULT_PCRE_RECMATCH_LIMIT, NULL), CL_SUCCESS);
    ck_assert_int_eq(cl_engine_set_num((struct cl_engine *)ctx.engine, CL_ENGINE_PCRE_MAX_FILESIZE, 1), CL_SUCCESS);

    ctx.fmap = map;
    ctx.recursion_stack[ctx.recursion_level].fmap = map;
    ctx.scanned = &scanned;
    ck_assert_int_eq(cli_scan_fmap(&ctx, CL_TYPE_ANY, false, NULL, AC_SCAN_VIR, NULL), CL_EMAXSIZE);

    map->need = matcher_unreadable_map;
    ck_assert_int_eq(cli_scan_fmap(&ctx, CL_TYPE_ANY, false, NULL, AC_SCAN_VIR, NULL), CL_EREAD);
    cl_fmap_close(map);
    ctx.fmap = &thefmap;
    ctx.recursion_stack[ctx.recursion_level].fmap = &thefmap;
}
END_TEST

START_TEST(test_fmap_matcher_counts_overlap_once)
{
    struct cli_matcher *root = ctx.engine->root[0];
    const size_t lengths[]   = {SCANBUFF, SCANBUFF + 1};
    uint64_t scanned         = 0;
    unsigned char *buffer    = calloc(SCANBUFF + 1, 1);
    size_t i;

    ck_assert_ptr_nonnull(buffer);

    root->ac_only = 1;
    ck_assert_int_eq(cli_ac_init(root, CLI_DEFAULT_AC_MINDEPTH, CLI_DEFAULT_AC_MAXDEPTH, 1), CL_SUCCESS);
    ck_assert_int_eq(cli_add_content_match_pattern(root, "Test.WindowOverlap", "6162636465666768",
                                                 0, 0, 0, "*", NULL, 0),
                     CL_SUCCESS);
    ck_assert_int_eq(cli_ac_buildtrie(root), CL_SUCCESS);
    ck_assert_uint_gt(root->maxpatlen, 0);
    ctx.scanned = &scanned;

    for (i = 0; i < sizeof(lengths) / sizeof(lengths[0]); ++i) {
        cl_fmap_t *map = cl_fmap_open_memory(buffer, lengths[i]);
        ck_assert_ptr_nonnull(map);
        ctx.fmap                                     = map;
        ctx.recursion_stack[ctx.recursion_level].fmap = map;
        scanned                                      = 0;

        ck_assert_int_eq(cli_scan_fmap(&ctx, CL_TYPE_ANY, false, NULL, AC_SCAN_VIR, NULL), CL_CLEAN);
        ck_assert_uint_eq(scanned, lengths[i]);

        cl_fmap_close(map);
    }
    ctx.fmap                                     = &thefmap;
    ctx.recursion_stack[ctx.recursion_level].fmap = &thefmap;
    free(buffer);
}
END_TEST

Suite *test_matchers_suite(void)
{
    Suite *s = suite_create("matchers");
    TCase *tc_matchers;
    TCase *tc_hex_negation;
    tc_matchers = tcase_create("matchers");
    suite_add_tcase(s, tc_matchers);
    tcase_add_checked_fixture(tc_matchers, setup, teardown);
    if (getenv("CLAMAV_TEST_PCRE_50GB"))
        tcase_set_timeout(tc_matchers, 1800);
    tcase_add_test(tc_matchers, test_hash_matcher_exact_size_does_not_narrow_file_length);
    tcase_add_test(tc_matchers, test_fmap_matcher_counts_overlap_once);
    tcase_add_test(tc_matchers, test_fmap_matcher_preserves_coverage_errors);
#if defined(C_LINUX) || defined(C_DARWIN)
    tcase_add_test(tc_matchers, test_pcre_disk_snapshot_preserves_offsets_and_errors);
#endif
    tcase_add_test(tc_matchers, test_ac_logical_pattern_does_not_keep_borrowed_virname);
    tcase_add_test(tc_matchers, test_ac_scanbuff);
    tcase_add_test(tc_matchers, test_logical_match_counts_beyond_32_bits);
    tcase_add_test(tc_matchers, test_buffer_matcher_does_not_wrap_absolute_offsets);
    tcase_add_test(tc_matchers, test_signature_offset_operands_reject_overflow);
    tcase_add_test(tc_matchers, test_strict_scans_do_not_reuse_permissive_cache);
    tcase_add_test(tc_matchers, test_engine_settings_preserve_certificate_directory);
    tcase_add_test(tc_matchers, test_large_file_mode_is_explicit_and_survives_settings_copy);
    tcase_add_loop_test(tc_matchers, test_ac_multipart_offsets_beyond_32_bits, 0, 2);
    tcase_add_test(tc_matchers, test_ac_repeated_prefix_does_not_shift_to_repeated_window);
    tcase_add_test(tc_matchers, test_ac_scanbuff_ex);
    tcase_add_test(tc_matchers, test_bm_scanbuff);
    tcase_add_loop_test(tc_matchers, test_bm_eof_position_beyond_32_bits, 0, 2);
    tcase_add_loop_test(tc_matchers, test_bm_relative_offsets_do_not_wrap, 0, 6);
    tcase_add_test(tc_matchers, test_pcre_scanbuff);
#if defined(HAVE_SYS_MMAN_H) && defined(MAP_ANONYMOUS)
    tcase_add_test(tc_matchers, test_pcre_eof_position_beyond_32_bits);
#endif
    tcase_add_test(tc_matchers, test_ac_scanbuff_allscan);
    tcase_add_test(tc_matchers, test_ac_scanbuff_allscan_ex);
    tcase_add_test(tc_matchers, test_bm_scanbuff_allscan);
    tcase_add_test(tc_matchers, test_pcre_scanbuff_allscan);
    tcase_add_test(tc_matchers, test_strict_pcre_limits_are_coverage_errors);

    tc_hex_negation = tcase_create("hex negation");
    suite_add_tcase(s, tc_hex_negation);
    tcase_add_checked_fixture(tc_hex_negation, setup, teardown);
    tcase_add_test(tc_hex_negation, test_ac_native_hex_negation_representation);
    return s;
}
