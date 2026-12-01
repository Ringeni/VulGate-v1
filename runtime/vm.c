#ifndef __KERNEL__
#define ebpf_jit_fn libebpf_jit_fn
#include "libebpf.h"
#undef ebpf_jit_fn
#endif
#include "autoshield.h"

#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/string.h>
typedef unsigned long shadow_uintptr;
#else
#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
typedef uintptr_t shadow_uintptr;
#endif

#ifndef __KERNEL__
static int vg_attach_hash_map(shadow_map *map)
{
    ebpf_state_t *state = ebpf_state__create();
    struct ebpf_map_attr attr;
    int id;

    if (!state) return -1;
    memset(&attr, 0, sizeof(attr));
    attr.type = EBPF_MAP_TYPE_HASH;
    attr.key_size = sizeof(shadow_u64);
    attr.value_size = sizeof(shadow_u64);
    attr.max_ents = map->capacity;
    id = ebpf_state__map_create(state, "vg", &attr);
    if (id < 0) {
        ebpf_state__destroy(state);
        return -1;
    }
    map->backend = state;
    map->backend_id = id;
    map->owns_backend = 1;
    return 0;
}
#endif

int shadow_map_init(shadow_map *map, shadow_u32 capacity)
{
    if (!map || capacity == 0) return -1;
    map->capacity = capacity;
    map->count = 0;
    map->backend = NULL;
    map->backend_id = -1;
    map->owns_backend = 0;
#ifndef __KERNEL__
    if (vg_attach_hash_map(map) != 0) return -1;
#endif
    return 0;
}

void shadow_map_release(shadow_map *map)
{
#ifndef __KERNEL__
    if (map && map->owns_backend && map->backend) {
        ebpf_state__destroy(map->backend);
        map->backend = NULL;
        map->owns_backend = 0;
        map->backend_id = -1;
    }
#else
    (void)map;
#endif
}

int shadow_map_get(const shadow_map *map, shadow_u64 key, shadow_u64 *value)
{
    shadow_u64 stored = 0;
    if (!map || !value || !map->backend) return -1;
#ifndef __KERNEL__
    if (ebpf_state__map_elem_lookup(map->backend, map->backend_id, &key, &stored) != 0)
        return -1;
    *value = stored;
    return 0;
#else
    (void)key;
    (void)stored;
    return -1;
#endif
}

int shadow_map_set(shadow_map *map, shadow_u64 key, shadow_u64 value)
{
    shadow_u64 stored = 0;
    int found;
    if (!map || !map->backend) return -1;
#ifndef __KERNEL__
    found = ebpf_state__map_elem_lookup(map->backend, map->backend_id, &key, &stored) == 0;
    if (!found && map->count >= map->capacity) return -2;
    if (ebpf_state__map_elem_update(map->backend, map->backend_id, &key, &value, 0) != 0)
        return -1;
    if (!found) map->count++;
    return 0;
#else
    (void)key;
    (void)value;
    (void)stored;
    (void)found;
    return -1;
#endif
}

int shadow_map_present(const shadow_map *map, shadow_u64 key)
{
    shadow_u64 value = 0;
    return shadow_map_get(map, key, &value) == 0 ? 1 : 0;
}

int shadow_map_delete(shadow_map *map, shadow_u64 key)
{
    if (!map || !map->backend) return -1;
#ifndef __KERNEL__
    if (ebpf_state__map_elem_delete(map->backend, map->backend_id, &key) != 0)
        return -1;
    if (map->count > 0) map->count--;
    return 0;
#else
    (void)key;
    return -1;
#endif
}

void shadow_ctx_init(shadow_ctx *ctx)
{
    if (ctx) {
        memset(ctx, 0, sizeof(*ctx));
    }
}

void shadow_policy_init(shadow_policy *policy)
{
    if (!policy) {
        return;
    }
    policy->step_limit = SHADOW_DEFAULT_STEP_LIMIT;
    policy->unknown_mode = SHADOW_UNKNOWN_BLOCK;
    policy->block_return = SHADOW_BLOCK_RETURN;
}

const char *shadow_decision_name(shadow_decision decision)
{
    switch (decision) {
    case SHADOW_PASS:
        return "PASS";
    case SHADOW_BLOCK:
        return "BLOCK";
    case SHADOW_UNKNOWN:
        return "UNKNOWN";
    case SHADOW_VM_ERROR:
        return "VM_ERROR";
    default:
        return "INVALID";
    }
}

int shadow_program_init(const void *data, size_t size, shadow_program *program)
{
    if (!data || !program || size == 0 || size % sizeof(ebpf_insn) != 0) {
        return -EINVAL;
    }

    memset(program, 0, sizeof(*program));
    program->insns = (const ebpf_insn *)data;
    program->len = size / sizeof(ebpf_insn);
    return 0;
}

#ifndef __KERNEL__
int shadow_program_load(const char *path, shadow_program *program)
{
    FILE *file;
    long size;
    size_t read_count;
    ebpf_insn *insns;
    int rc;

    if (!path || !program) {
        return -EINVAL;
    }

    file = fopen(path, "rb");
    if (!file) {
        return -errno;
    }
    if (fseek(file, 0, SEEK_END) != 0) {
        fclose(file);
        return -errno;
    }
    size = ftell(file);
    if (size <= 0 || size % (long)sizeof(ebpf_insn) != 0) {
        fclose(file);
        return -EINVAL;
    }
    rewind(file);

    insns = (ebpf_insn *)calloc((size_t)size / sizeof(ebpf_insn), sizeof(ebpf_insn));
    if (!insns) {
        fclose(file);
        return -ENOMEM;
    }
    read_count = fread(insns, 1, (size_t)size, file);
    fclose(file);
    if (read_count != (size_t)size) {
        free(insns);
        return -EIO;
    }

    rc = shadow_program_init(insns, (size_t)size, program);
    if (rc != 0) {
        free(insns);
        memset(program, 0, sizeof(*program));
        return rc;
    }
    return 0;
}

void shadow_program_free(shadow_program *program)
{
    if (!program) {
        return;
    }
    shadow_program_release_runtime(program);
    free((void *)program->insns);
    program->insns = NULL;
    program->len = 0;
}
#endif

static int run_helper(shadow_u64 helper_id,
                      shadow_u64 regs[11],
                      shadow_u64 scratch[SHADOW_MAX_SCRATCH],
                      const shadow_ctx *ctx,
                      shadow_stats *stats)
{
    shadow_u8 v8 = 0;
    shadow_u16 v16 = 0;
    shadow_u32 v32 = 0;
    shadow_u64 v64 = 0;

    if (stats) {
        stats->helper_calls++;
    }

    switch (helper_id) {
    case SHADOW_HELPER_GET_ARG:
        if (regs[1] >= SHADOW_MAX_ARGS) {
            regs[0] = (shadow_u64)-1;
            return -1;
        }
        regs[0] = ctx->args[regs[1]];
        return 0;
    case SHADOW_HELPER_SAFE_READ_U8:
        if (stats) {
            stats->safe_reads++;
        }
        if (safe_read(&v8, (const void *)(shadow_uintptr)regs[1], sizeof(v8)) != 0) {
            regs[0] = (shadow_u64)-1;
            return -1;
        }
        regs[0] = v8;
        return 0;
    case SHADOW_HELPER_SAFE_READ_U16:
        if (stats) {
            stats->safe_reads++;
        }
        if (safe_read(&v16, (const void *)(shadow_uintptr)regs[1], sizeof(v16)) != 0) {
            regs[0] = (shadow_u64)-1;
            return -1;
        }
        regs[0] = v16;
        return 0;
    case SHADOW_HELPER_SAFE_READ_U32:
        if (stats) {
            stats->safe_reads++;
        }
        if (safe_read(&v32, (const void *)(shadow_uintptr)regs[1], sizeof(v32)) != 0) {
            regs[0] = (shadow_u64)-1;
            return -1;
        }
        regs[0] = v32;
        return 0;
    case SHADOW_HELPER_SAFE_READ_U64:
        if (stats) {
            stats->safe_reads++;
        }
        if (safe_read(&v64, (const void *)(shadow_uintptr)regs[1], sizeof(v64)) != 0) {
            regs[0] = (shadow_u64)-1;
            return -1;
        }
        regs[0] = v64;
        return 0;
    case SHADOW_HELPER_GET_REG:
        if (regs[1] >= SHADOW_MAX_REGS) {
            regs[0] = (shadow_u64)-1;
            return -1;
        }
        regs[0] = ctx->regs[regs[1]];
        return 0;
    case SHADOW_HELPER_SET_REG:
        if (regs[1] >= SHADOW_MAX_REGS) {
            regs[0] = (shadow_u64)-1;
            return -1;
        }
        ((shadow_ctx *)ctx)->regs[regs[1]] = regs[2];
        regs[0] = 0;
        return 0;
    case SHADOW_HELPER_SCRATCH_LOAD:
        if (regs[1] >= SHADOW_MAX_SCRATCH) {
            regs[0] = (shadow_u64)-1;
            return -1;
        }
        regs[0] = scratch[regs[1]];
        return 0;
    case SHADOW_HELPER_SCRATCH_STORE:
        if (regs[1] >= SHADOW_MAX_SCRATCH) {
            regs[0] = (shadow_u64)-1;
            return -1;
        }
        scratch[regs[1]] = regs[2];
        regs[0] = 0;
        return 0;
    case SHADOW_HELPER_MAP_SET:
        if (!ctx->maps || regs[1] >= ctx->map_count) {
            regs[0] = (shadow_u64)-1;
            return 0;
        }
        regs[0] = (shadow_u64)shadow_map_set(&ctx->maps[regs[1]], regs[2], regs[3]);
        return 0;
    case SHADOW_HELPER_MAP_GET: {
        shadow_u64 value = 0;
        if (!ctx->maps || regs[1] >= ctx->map_count ||
            shadow_map_get(&ctx->maps[regs[1]], regs[2], &value) != 0) {
            regs[0] = 0;
            return 0;
        }
        if (regs[3] != 0) {
            shadow_map_delete(&ctx->maps[regs[1]], regs[2]);
        }
        regs[0] = value;
        return 0;
    }
    case SHADOW_HELPER_MAP_PRESENT:
        if (!ctx->maps || regs[1] >= ctx->map_count) {
            regs[0] = 0;
            return 0;
        }
        regs[0] = (shadow_u64)shadow_map_present(&ctx->maps[regs[1]], regs[2]);
        return 0;
    case SHADOW_HELPER_MAP_DELETE:
        if (!ctx->maps || regs[1] >= ctx->map_count) {
            regs[0] = (shadow_u64)-1;
            return 0;
        }
        regs[0] = (shadow_u64)shadow_map_delete(&ctx->maps[regs[1]], regs[2]);
        return 0;
    default:
        regs[0] = SHADOW_VM_ERROR;
        return -1;
    }
}

#ifndef __KERNEL__
const char vg_libebpf_ffi_anchor = 0;
extern const char _start_libebpf_exported_function __attribute__((alias("vg_libebpf_ffi_anchor")));
extern const char _end_libebpf_exported_function __attribute__((alias("vg_libebpf_ffi_anchor")));

#define VG_VM_SLOTS 64

struct vg_vm_slot {
    const shadow_program *program;
    const ebpf_insn *insns;
    size_t len;
    ebpf_vm_t *vm;
};

static struct vg_vm_slot vg_vm_slots[VG_VM_SLOTS];
static atomic_flag vg_vm_lock = ATOMIC_FLAG_INIT;
static _Thread_local const shadow_ctx *vg_active_ctx;
static _Thread_local shadow_u64 *vg_active_scratch;
static _Thread_local shadow_stats *vg_active_stats;

_Static_assert(sizeof(struct libebpf_insn) == sizeof(ebpf_insn), "ebpf instruction layout");

static void vg_vm_lock_acquire(void)
{
    while (atomic_flag_test_and_set_explicit(&vg_vm_lock, memory_order_acquire)) {
    }
}

static void vg_vm_lock_release(void)
{
    atomic_flag_clear_explicit(&vg_vm_lock, memory_order_release);
}

static uint64_t vg_call_helper(uint64_t helper_id, uint64_t r1, uint64_t r2,
                               uint64_t r3, uint64_t r4, uint64_t r5)
{
    shadow_u64 regs[11];

    memset(regs, 0, sizeof(regs));
    regs[1] = r1;
    regs[2] = r2;
    regs[3] = r3;
    regs[4] = r4;
    regs[5] = r5;
    if (vg_active_ctx && vg_active_scratch)
        run_helper(helper_id, regs, vg_active_scratch, vg_active_ctx, vg_active_stats);
    else
        regs[0] = (shadow_u64)-1;
    return regs[0];
}

#define VG_HELPER(id, name) \
static uint64_t name(uint64_t a, uint64_t b, uint64_t c, uint64_t d, uint64_t e) \
{ return vg_call_helper((id), a, b, c, d, e); }

VG_HELPER(SHADOW_HELPER_GET_ARG, vg_helper_get_arg)
VG_HELPER(SHADOW_HELPER_SAFE_READ_U8, vg_helper_read_u8)
VG_HELPER(SHADOW_HELPER_GET_REG, vg_helper_get_reg)
VG_HELPER(SHADOW_HELPER_SAFE_READ_U16, vg_helper_read_u16)
VG_HELPER(SHADOW_HELPER_SAFE_READ_U32, vg_helper_read_u32)
VG_HELPER(SHADOW_HELPER_SAFE_READ_U64, vg_helper_read_u64)
VG_HELPER(SHADOW_HELPER_SCRATCH_LOAD, vg_helper_scratch_load)
VG_HELPER(SHADOW_HELPER_SCRATCH_STORE, vg_helper_scratch_store)
VG_HELPER(SHADOW_HELPER_MAP_SET, vg_helper_map_set)
VG_HELPER(SHADOW_HELPER_MAP_GET, vg_helper_map_get)
VG_HELPER(SHADOW_HELPER_MAP_PRESENT, vg_helper_map_present)
VG_HELPER(SHADOW_HELPER_MAP_DELETE, vg_helper_map_delete)
VG_HELPER(SHADOW_HELPER_SET_REG, vg_helper_set_reg)
#undef VG_HELPER

static int vg_register_helpers(ebpf_vm_t *vm)
{
    return ebpf_vm_register_external_helper(vm, SHADOW_HELPER_GET_ARG, "vg_get_arg", vg_helper_get_arg) ||
           ebpf_vm_register_external_helper(vm, SHADOW_HELPER_SAFE_READ_U8, "vg_read_u8", vg_helper_read_u8) ||
           ebpf_vm_register_external_helper(vm, SHADOW_HELPER_GET_REG, "vg_get_reg", vg_helper_get_reg) ||
           ebpf_vm_register_external_helper(vm, SHADOW_HELPER_SAFE_READ_U16, "vg_read_u16", vg_helper_read_u16) ||
           ebpf_vm_register_external_helper(vm, SHADOW_HELPER_SAFE_READ_U32, "vg_read_u32", vg_helper_read_u32) ||
           ebpf_vm_register_external_helper(vm, SHADOW_HELPER_SAFE_READ_U64, "vg_read_u64", vg_helper_read_u64) ||
           ebpf_vm_register_external_helper(vm, SHADOW_HELPER_SCRATCH_LOAD, "vg_scratch_load", vg_helper_scratch_load) ||
           ebpf_vm_register_external_helper(vm, SHADOW_HELPER_SCRATCH_STORE, "vg_scratch_store", vg_helper_scratch_store) ||
           ebpf_vm_register_external_helper(vm, SHADOW_HELPER_MAP_SET, "vg_map_set", vg_helper_map_set) ||
           ebpf_vm_register_external_helper(vm, SHADOW_HELPER_MAP_GET, "vg_map_get", vg_helper_map_get) ||
           ebpf_vm_register_external_helper(vm, SHADOW_HELPER_MAP_PRESENT, "vg_map_present", vg_helper_map_present) ||
           ebpf_vm_register_external_helper(vm, SHADOW_HELPER_MAP_DELETE, "vg_map_delete", vg_helper_map_delete) ||
           ebpf_vm_register_external_helper(vm, SHADOW_HELPER_SET_REG, "vg_set_reg", vg_helper_set_reg);
}

static ebpf_vm_t *vg_load_vm(const shadow_program *program)
{
    ebpf_vm_t *vm = ebpf_vm_create();
    if (!vm) return NULL;
    if (vg_register_helpers(vm) ||
        ebpf_vm_load_instructions(vm, (const struct libebpf_insn *)program->insns, program->len) != 0) {
        ebpf_vm_destroy(vm);
        return NULL;
    }
    return vm;
}

static ebpf_vm_t *vg_acquire_vm(const shadow_program *program, int *ephemeral)
{
    ebpf_vm_t *created;
    size_t index;

    *ephemeral = 0;
    vg_vm_lock_acquire();
    for (index = 0; index < VG_VM_SLOTS; index++) {
        if (vg_vm_slots[index].program == program &&
            vg_vm_slots[index].insns == program->insns &&
            vg_vm_slots[index].len == program->len &&
            vg_vm_slots[index].vm) {
            ebpf_vm_t *vm = vg_vm_slots[index].vm;
            vg_vm_lock_release();
            return vm;
        }
    }
    vg_vm_lock_release();
    created = vg_load_vm(program);
    if (!created) return NULL;
    vg_vm_lock_acquire();
    for (index = 0; index < VG_VM_SLOTS; index++) {
        if (vg_vm_slots[index].program == program &&
            vg_vm_slots[index].insns == program->insns &&
            vg_vm_slots[index].len == program->len &&
            vg_vm_slots[index].vm) {
            ebpf_vm_t *vm = vg_vm_slots[index].vm;
            vg_vm_lock_release();
            ebpf_vm_destroy(created);
            return vm;
        }
    }
    for (index = 0; index < VG_VM_SLOTS; index++) {
        if (!vg_vm_slots[index].vm) {
            vg_vm_slots[index].program = program;
            vg_vm_slots[index].insns = program->insns;
            vg_vm_slots[index].len = program->len;
            vg_vm_slots[index].vm = created;
            vg_vm_lock_release();
            return created;
        }
    }
    vg_vm_lock_release();
    *ephemeral = 1;
    return created;
}

void shadow_program_release_runtime(shadow_program *program)
{
    size_t index;
    ebpf_vm_t *vm = NULL;

    if (!program) return;
    vg_vm_lock_acquire();
    for (index = 0; index < VG_VM_SLOTS; index++) {
        if (vg_vm_slots[index].program == program && vg_vm_slots[index].vm) {
            vm = vg_vm_slots[index].vm;
            memset(&vg_vm_slots[index], 0, sizeof(vg_vm_slots[index]));
            break;
        }
    }
    vg_vm_lock_release();
    if (vm) ebpf_vm_destroy(vm);
}

static shadow_decision run_ebpf_interpreter(const shadow_ctx *ctx,
                                            const shadow_program *program,
                                            const shadow_policy *policy,
                                            shadow_stats *stats)
{
    shadow_u64 scratch[SHADOW_MAX_SCRATCH];
    const shadow_ctx *prev_ctx;
    shadow_u64 *prev_scratch;
    shadow_stats *prev_stats;
    ebpf_vm_t *vm;
    uint64_t result = 0;
    int ephemeral = 0;
    int rc;

    (void)policy;
    if (!ctx || !program || !program->insns || program->len == 0)
        return SHADOW_VM_ERROR;
    if (stats) memset(stats, 0, sizeof(*stats));
    memset(scratch, 0, sizeof(scratch));
    vm = vg_acquire_vm(program, &ephemeral);
    if (!vm) return SHADOW_VM_ERROR;
    prev_ctx = vg_active_ctx;
    prev_scratch = vg_active_scratch;
    prev_stats = vg_active_stats;
    vg_active_ctx = ctx;
    vg_active_scratch = scratch;
    vg_active_stats = stats;
    rc = ebpf_vm_run(vm, NULL, 0, &result);
    vg_active_ctx = prev_ctx;
    vg_active_scratch = prev_scratch;
    vg_active_stats = prev_stats;
    if (ephemeral) ebpf_vm_destroy(vm);
    if (rc != 0) return SHADOW_VM_ERROR;
    if (result == SHADOW_PASS || result == SHADOW_BLOCK || result == SHADOW_UNKNOWN)
        return (shadow_decision)result;
    return SHADOW_VM_ERROR;
}
#else
static shadow_decision run_ebpf_interpreter(const shadow_ctx *ctx,
                                            const shadow_program *program,
                                            const shadow_policy *policy,
                                            shadow_stats *stats)
{
    (void)ctx;
    (void)program;
    (void)policy;
    (void)stats;
    return SHADOW_VM_ERROR;
}

void shadow_program_release_runtime(shadow_program *program)
{
    (void)program;
}
#endif
shadow_decision run_ebpf_vm(const shadow_ctx *ctx,
                            const shadow_program *program,
                            const shadow_policy *policy,
                            shadow_stats *stats)
{
    if (program && program->jit_entry) {
        return program->jit_entry(ctx, program, policy, stats);
    }
    return run_ebpf_interpreter(ctx, program, policy, stats);
}
