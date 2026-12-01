#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "autoshield.h"
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#define VG_EXPORT __declspec(dllexport)
#define VG_TLS _Thread_local
#elif defined(__APPLE__)
#include <mach/mach.h>
#include <mach/mach_vm.h>
#define VG_EXPORT __attribute__((visibility("default")))
#define VG_TLS _Thread_local
#else
#include <sys/uio.h>
#include <unistd.h>
#define VG_EXPORT __attribute__((visibility("default")))
#define VG_TLS _Thread_local
#endif

typedef struct vg_program {
    shadow_program program;
    ebpf_insn code[];
} vg_program;

VG_EXPORT unsigned vg_abi_version(void) { return 1; }

VG_EXPORT vg_program *vg_program_create(const void *code, unsigned size)
{
    vg_program *handle;
    if (!code || !size || size % sizeof(ebpf_insn) ||
        size > SHADOW_MAX_PROGRAM_INSNS * sizeof(ebpf_insn))
        return NULL;
    handle = calloc(1, sizeof(*handle) + size);
    if (!handle)
        return NULL;
    memcpy(handle->code, code, size);
    if (shadow_program_init(handle->code, size, &handle->program)) {
        free(handle);
        return NULL;
    }
    return handle;
}

VG_EXPORT void vg_program_destroy(vg_program *handle)
{
    if (!handle) return;
    shadow_program_release_runtime(&handle->program);
    free(handle);
}

VG_EXPORT unsigned vg_shadow_map_size(void) { return (unsigned)sizeof(shadow_map); }

VG_EXPORT shadow_map *vg_map_pool_create(unsigned count, unsigned capacity)
{
    shadow_map *maps;
    if (!count || count > SHADOW_MAX_MAPS || !capacity) return NULL;
    maps = calloc(count, sizeof(shadow_map));
    if (!maps) return NULL;
    for (unsigned index = 0; index < count; index++) {
        if (shadow_map_init(&maps[index], capacity) != 0) {
            for (unsigned previous = 0; previous < index; previous++)
                shadow_map_release(&maps[previous]);
            free(maps);
            return NULL;
        }
    }
    return maps;
}

VG_EXPORT void vg_map_pool_destroy(shadow_map *maps, unsigned count)
{
    if (!maps) return;
    for (unsigned index = 0; index < count; index++)
        shadow_map_release(&maps[index]);
    free(maps);
}

VG_EXPORT int vg_map_pool_get(shadow_map *maps, unsigned index, shadow_u64 key,
                              shadow_u64 *out)
{
    if (!maps || !out) return -1;
    return shadow_map_get(&maps[index], key, out);
}

VG_EXPORT int vg_run_with_maps(const vg_program *handle, const shadow_u64 *args,
                               const shadow_u64 *observations, unsigned step_limit,
                               shadow_map *maps, unsigned map_count,
                               shadow_stats *stats)
{
    shadow_ctx ctx;
    shadow_policy policy;
    if (!handle || !args || !observations || !stats)
        return SHADOW_VM_ERROR;
    shadow_ctx_init(&ctx);
    shadow_policy_init(&policy);
    memcpy(ctx.args, args, sizeof(ctx.args));
    memcpy(ctx.regs, observations, sizeof(ctx.regs));
    ctx.maps = maps;
    ctx.map_count = map_count;
    policy.step_limit = step_limit;
    return run_ebpf_vm(&ctx, &handle->program, &policy, stats);
}

VG_EXPORT int vg_run(const vg_program *handle, const shadow_u64 *args,
                     const shadow_u64 *observations, unsigned step_limit,
                     shadow_stats *stats)
{
    return vg_run_with_maps(handle, args, observations, step_limit, NULL, 0, stats);
}

static int raw_safe_read(void *dst, const void *src, size_t len)
{
    if (!dst || !src)
        return -1;
#ifdef _WIN32
    SIZE_T copied = 0;
    return ReadProcessMemory(GetCurrentProcess(), src, dst, len, &copied) &&
           copied == len ? 0 : -1;
#elif defined(__APPLE__)
    mach_vm_size_t copied = 0;
    kern_return_t rc = mach_vm_read_overwrite(mach_task_self(),
        (mach_vm_address_t)(uintptr_t)src, len,
        (mach_vm_address_t)(uintptr_t)dst, &copied);
    return rc == KERN_SUCCESS && copied == len ? 0 : -1;
#else
    struct iovec local = {dst, len};
    struct iovec remote = {(void *)src, len};
    return process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == (ssize_t)len ? 0 : -1;
#endif
}

int safe_read(void *dst, const void *src, size_t len)
{
    return raw_safe_read(dst, src, len);
}


