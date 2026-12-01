#include "autoshield.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static ebpf_insn insn(unsigned code, unsigned dst, unsigned src, int off, int imm)
{
    ebpf_insn item;
    item.code = (shadow_u8)code;
    item.regs = (shadow_u8)(((src & 15u) << 4) | (dst & 15u));
    item.off = (shadow_s16)off;
    item.imm = imm;
    return item;
}

static int run_code(const ebpf_insn *code, size_t count, shadow_ctx *ctx,
                    shadow_decision *decision, shadow_u64 *steps)
{
    shadow_program program;
    shadow_stats stats;
    memset(&program, 0, sizeof(program));
    if (shadow_program_init(code, count * sizeof(*code), &program) != 0)
        return -1;
    *decision = run_ebpf_vm(ctx, &program, &stats);
    if (steps)
        *steps = stats.instructions;
    shadow_program_release_runtime(&program);
    return 0;
}

static int expect_decision(const char *name, shadow_decision got, shadow_decision want)
{
    if (got == want)
        return 0;
    fprintf(stderr, "%s: decision %d, want %d\n", name, (int)got, (int)want);
    return 1;
}

static int self_test(void)
{
    shadow_map map;
    shadow_map tiny;
    shadow_ctx ctx;
    shadow_decision decision;
    shadow_u64 value = 0;
    int failed = 0;
    ebpf_insn block_code[] = {
        insn(0xB7, 0, 0, 0, 1),
        insn(0x95, 0, 0, 0, 0),
    };
    ebpf_insn pass_code[] = {
        insn(0xB7, 0, 0, 0, 0),
        insn(0x95, 0, 0, 0, 0),
    };
    ebpf_insn bad_code[] = {
        insn(0xB7, 0, 0, 0, 7),
        insn(0x95, 0, 0, 0, 0),
    };
    ebpf_insn arg_code[] = {
        insn(0xB7, 1, 0, 0, 0),
        insn(0x85, 0, 0, 0, 1),
        insn(0xBF, 6, 0, 0, 0),
        insn(0xB7, 7, 0, 0, 42),
        insn(0xB7, 0, 0, 0, 1),
        insn(0x1D, 6, 7, 1, 0),
        insn(0xB7, 0, 0, 0, 0),
        insn(0x95, 0, 0, 0, 0),
    };
    ebpf_insn read_code[] = {
        insn(0xB7, 1, 0, 0, 0),
        insn(0x85, 0, 0, 0, 2),
        insn(0xB7, 0, 0, 0, 1),
        insn(0x95, 0, 0, 0, 0),
    };
    ebpf_insn loop_code[] = {
        insn(0xB7, 4, 0, 0, 100),
        insn(0x17, 4, 0, 0, 1),
        insn(0x25, 4, 0, -2, 0),
        insn(0xB7, 0, 0, 0, 0),
        insn(0x95, 0, 0, 0, 0),
    };
    ebpf_insn map_code[] = {
        insn(0xB7, 1, 0, 0, 0),
        insn(0xB7, 2, 0, 0, 7),
        insn(0xB7, 3, 0, 0, 99),
        insn(0x85, 0, 0, 0, 9),
        insn(0xB7, 1, 0, 0, 0),
        insn(0xB7, 2, 0, 0, 7),
        insn(0xB7, 3, 0, 0, 0),
        insn(0x85, 0, 0, 0, 11),
        insn(0x95, 0, 0, 0, 0),
    };
    ebpf_insn take_code[] = {
        insn(0xB7, 1, 0, 0, 0),
        insn(0xB7, 2, 0, 0, 7),
        insn(0xB7, 3, 0, 0, 1),
        insn(0x85, 0, 0, 0, 10),
        insn(0xBF, 6, 0, 0, 0),
        insn(0xB7, 7, 0, 0, 99),
        insn(0xB7, 0, 0, 0, 1),
        insn(0x1D, 6, 7, 1, 0),
        insn(0xB7, 0, 0, 0, 0),
        insn(0x95, 0, 0, 0, 0),
    };

    memset(&map, 0, sizeof(map));
    memset(&tiny, 0, sizeof(tiny));
    if (shadow_map_init(&map, 4) != 0)
        return fprintf(stderr, "map init failed\n"), 1;
    if (shadow_map_set(&map, 7, 99) != 0 || shadow_map_get(&map, 7, &value) != 0 ||
        value != 99 || map.count != 1)
        failed += fprintf(stderr, "hash set/get failed\n");
    if (shadow_map_init(&tiny, 1) != 0)
        return fprintf(stderr, "tiny map init failed\n"), 1;
    if (shadow_map_set(&tiny, 1, 5) != 0 || shadow_map_set(&tiny, 2, 6) != -2 || tiny.count != 1)
        failed += fprintf(stderr, "capacity limit failed\n");
    if (shadow_map_get(&tiny, 2, &value) == 0)
        failed += fprintf(stderr, "rejected key was stored\n");
    if (shadow_map_delete(&tiny, 2) != -1 || shadow_map_delete(&tiny, 1) != 0 ||
        shadow_map_present(&tiny, 1) != 0 || tiny.count != 0)
        failed += fprintf(stderr, "delete failed\n");

    shadow_ctx_init(&ctx);
    if (run_code(block_code, 2, &ctx, &decision, NULL) != 0)
        return 1;
    failed += expect_decision("block", decision, SHADOW_BLOCK);
    if (run_code(pass_code, 2, &ctx, &decision, NULL) != 0)
        return 1;
    failed += expect_decision("pass", decision, SHADOW_PASS);
    if (run_code(bad_code, 2, &ctx, &decision, NULL) != 0)
        return 1;
    failed += expect_decision("bad-r0", decision, SHADOW_VM_ERROR);
    ctx.args[0] = 42;
    if (run_code(arg_code, sizeof(arg_code) / sizeof(arg_code[0]), &ctx, &decision, NULL) != 0)
        return 1;
    failed += expect_decision("get-arg", decision, SHADOW_BLOCK);
    if (run_code(read_code, sizeof(read_code) / sizeof(read_code[0]), &ctx, &decision, NULL) != 0)
        return 1;
    failed += expect_decision("read-continues", decision, SHADOW_BLOCK);
    if (run_code(loop_code, sizeof(loop_code) / sizeof(loop_code[0]), &ctx, &decision, NULL) != 0)
        return 1;
    failed += expect_decision("bounded-loop", decision, SHADOW_PASS);
    ctx.maps = &map;
    ctx.map_count = 1;
    if (run_code(map_code, sizeof(map_code) / sizeof(map_code[0]), &ctx, &decision, NULL) != 0)
        return 1;
    failed += expect_decision("map-present", decision, SHADOW_BLOCK);
    value = 0;
    if (shadow_map_get(&map, 7, &value) != 0 || value != 99)
        failed += fprintf(stderr, "vm map set did not reach the hash map\n");
    if (run_code(take_code, sizeof(take_code) / sizeof(take_code[0]), &ctx, &decision, NULL) != 0)
        return 1;
    failed += expect_decision("map-take", decision, SHADOW_BLOCK);
    if (shadow_map_present(&map, 7) != 0 || map.count != 0)
        failed += fprintf(stderr, "map take did not delete the hash entry\n");
    shadow_map_release(&map);
    shadow_map_release(&tiny);
    return failed ? 1 : 0;
}

static int exec_file(const char *path, shadow_ctx *ctx, shadow_decision *decision)
{
    shadow_program program;
    shadow_stats stats;
    if (shadow_program_load(path, &program) != 0) {
        fprintf(stderr, "load failed: %s\n", path);
        return -1;
    }
    *decision = run_ebpf_vm(ctx, &program, &stats);
    shadow_program_free(&program);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 2 || strcmp(argv[1], "self") == 0)
        return self_test();
    if (strcmp(argv[1], "exec") == 0 && argc >= 5) {
        shadow_ctx ctx;
        shadow_map *maps = NULL;
        unsigned map_count = (unsigned)strtoul(argv[3], NULL, 10);
        unsigned capacity = (unsigned)strtoul(argv[4], NULL, 10);
        shadow_decision decision = SHADOW_VM_ERROR;
        unsigned index;
        shadow_ctx_init(&ctx);
        if (map_count) {
            maps = calloc(map_count, sizeof(*maps));
            if (!maps)
                return 1;
            for (index = 0; index < map_count; index++) {
                if (shadow_map_init(&maps[index], capacity) != 0)
                    return 1;
            }
            ctx.maps = maps;
            ctx.map_count = map_count;
        }
        for (index = 5; index < (unsigned)argc && index - 5 < SHADOW_MAX_ARGS; index++)
            ctx.args[index - 5] = strtoull(argv[index], NULL, 0);
        if (exec_file(argv[2], &ctx, &decision) != 0)
            return 1;
        printf("%d\n", (int)decision);
        for (index = 0; index < map_count; index++)
            shadow_map_release(&maps[index]);
        free(maps);
        return 0;
    }
    if (strcmp(argv[1], "pair") == 0 && argc == 5) {
        shadow_ctx ctx;
        shadow_map map;
        shadow_decision first = SHADOW_VM_ERROR;
        shadow_decision second = SHADOW_VM_ERROR;
        shadow_u64 value = 0;
        unsigned capacity = (unsigned)strtoul(argv[2], NULL, 10);
        if (capacity == 0 || capacity > 16)
            return 1;
        memset(&map, 0, sizeof(map));
        if (shadow_map_init(&map, capacity) != 0)
            return 1;
        shadow_ctx_init(&ctx);
        ctx.maps = &map;
        ctx.map_count = 1;
        if (exec_file(argv[3], &ctx, &first) != 0 ||
            exec_file(argv[4], &ctx, &second) != 0)
            return 1;
        if (shadow_map_get(&map, 3, &value) != 0)
            value = 0;
        printf("%d %d %llu %u\n", (int)first, (int)second,
               (unsigned long long)value, map.count);
        shadow_map_release(&map);
        return 0;
    }
    fprintf(stderr, "usage: %s self | exec PROGRAM MAPS CAPACITY [args...] | pair CAPACITY OBSERVE CHECK\n", argv[0]);
    return 2;
}
