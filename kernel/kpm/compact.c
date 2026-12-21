#include <linux/export.h>
#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/fs.h>
#include <linux/kernfs.h>
#include <linux/file.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/uaccess.h>
#include <linux/elf.h>
#include <linux/kallsyms.h>
#include <linux/version.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/rcupdate.h>
#include <linux/utsname.h>
#include <linux/sched.h>
#include <asm/elf.h>
#include <linux/vmalloc.h>
#include <linux/mm.h>
#include <linux/string.h>
#include <asm/cacheflush.h>
#include <linux/module.h>
#include <linux/vmalloc.h>
#include <linux/set_memory.h>
#include <linux/version.h>
#include <linux/export.h>
#include <linux/slab.h>
#include "infra/symbol_resolver.h"
#include "kpm.h"
#include "compact.h"
#include "policy/allowlist.h"
#include "manager/manager_identity.h"

static int sukisu_is_su_allow_uid(uid_t uid)
{
    return ksu_is_allow_uid_for_current(uid) ? 1 : 0;
}

static int sukisu_get_ap_mod_exclude(uid_t uid)
{
    return 0; /* Not supported */
}

static int sukisu_is_uid_should_umount(uid_t uid)
{
    return ksu_uid_should_umount(uid) ? 1 : 0;
}

static int sukisu_is_current_uid_manager(void)
{
    return is_manager();
}

static uid_t sukisu_get_manager_uid(void)
{
    return ksu_manager_appid;
}

static void sukisu_set_manager_uid(uid_t uid, int force)
{
    if (force || ksu_manager_appid == -1)
        ksu_manager_appid = uid;
}

/*
 * KernelPatch environment symbols that KPM modules reference as UND.
 * Scalar data symbols (kpver/has_syscall_wrapper/kver/...) are served via
 * the integer value table below (slot holds the raw value); function-ish
 * shims live in address_symbol[].
 */

static char *kpm_kf_strncat(char *dest, const char *src, size_t count)
{
    return strncat(dest, src, count);
}

static int kpm_compat_copy_to_user(void __user *to, const void *from, int n)
{
    return copy_to_user(to, from, n) ? -EFAULT : n;
}

static int kpm_compat_strncpy_from_user(char *dst, const char __user *src, int n)
{
    long r = strncpy_from_user(dst, src, n);
    return (int)r;
}

/*
 * KernelPatch runtime shims that KPMs reference as UND:
 *   kf_memcpy / kf_memset / kf_memcmp / kf_strcmp / kf_strncmp / kf_strlen
 * The kernel exports memcpy/memset/etc, but their arm64 assembly entry may
 * not be callable with the plain ABI (kcfi, bti). Wrap them.
 */
static void *kpm_kf_memcpy(void *dest, const void *src, size_t n)
{
    return memcpy(dest, src, n);
}

static void *kpm_kf_memset(void *s, int c, size_t n)
{
    return memset(s, c, n);
}

static int kpm_kf_memcmp(const void *a, const void *b, size_t n)
{
    return memcmp(a, b, n);
}

static int kpm_kf_strcmp(const char *a, const char *b)
{
    return strcmp(a, b);
}

static int kpm_kf_strncmp(const char *a, const char *b, size_t n)
{
    return strncmp(a, b, n);
}

static size_t kpm_kf_strlen(const char *s)
{
    return strlen(s);
}

/* Extra freestanding libc entries the full kp-kid UND set references. */
static void *kpm_kf_memmove(void *dest, const void *src, size_t n)
{
    return memmove(dest, src, n);
}

static char *kpm_kf_strcpy(char *dest, const char *src)
{
    return strcpy(dest, src);
}

static char *kpm_kf_strncpy(char *dest, const char *src, size_t n)
{
    return strncpy(dest, src, n);
}

static char *kpm_kf_strchr(const char *s, int c)
{
    return strchr(s, c);
}

static char *kpm_kf_strstr(const char *haystack, const char *needle)
{
    return strstr(haystack, needle);
}

static int kpm_kf_snprintf(char *buf, size_t size, const char *fmt, ...)
{
    va_list ap;
    int r;
    va_start(ap, fmt);
    r = vsnprintf(buf, size, fmt, ap);
    va_end(ap);
    return r;
}

static int kpm_kf_vsnprintf(char *buf, size_t size, const char *fmt, va_list ap)
{
    return vsnprintf(buf, size, fmt, ap);
}

/*
 * Best-effort copy_to_user_stack(): reserve len bytes on the current user
 * stack and copy kernel data there. Used by KP sucompat/exec paths. Mirrors
 * kernel/patch/common/utils.c; current_user_stack_pointer() is provided by
 * arm64 asm when available.
 */
static void *__user kpm_copy_to_user_stack(const void *data, int len)
{
    unsigned long addr;
    int cplen;
#ifdef current_user_stack_pointer
    addr = current_user_stack_pointer();
#else
    addr = (unsigned long)task_stack_page(current) + THREAD_SIZE;
#endif
    addr -= (unsigned long)len;
    addr &= ~0xFUL;
    cplen = copy_to_user((void __user *)addr, data, len);
    return cplen > 0 ? (void __user *)addr : (void *)(long)cplen;
}

/* Runtime kernel version in KP VERSION() encoding (major<<16|minor<<8|patch),
 * parsed from utsname so the same KO works across 6.6.x patchlevels (generic,
 * no per-device table). */
static unsigned long kpm_runtime_kver(void)
{
    static unsigned long cached;
    static int done;
    unsigned int maj = 0, min = 0, pat = 0;

    if (done)
        return cached;
    done = 1;
    if (sscanf(init_uts_ns.name.release, "%u.%u.%u", &maj, &min, &pat) >= 2)
        cached = ((unsigned long)maj << 16) | ((unsigned long)min << 8) | pat;
    else
        cached = (LINUX_VERSION_CODE & 0xffff);
    return cached;
}

/*
 * KernelPatch exposes current_uid() returning uid_t to KPMs.
 * from_kuid() must be called on the kuid_t the task_struct holds.
 */
static uid_t kpm_current_uid(void)
{
    return from_kuid(&init_user_ns, current_uid());
}

/*
 * arm64 GKI always uses the SYSCALL_WRAPPER convention (syscall handlers take
 * a single struct pt_regs *). Exposed as the integer value symbol
 * has_syscall_wrapper=1 in value_symbol[] (it is an `extern int` data symbol).
 */

/*
 * Inline-hook runtime wiring. hook_wrap / unhook live in the ported
 * KernelPatch base kernel/kpm/kphook/hook.c (included via hook_engine.c).
 * KPMs also ask for fp_wrap_syscalln / fp_unwrap_syscalln as separate UND
 * symbols; the LKM port maps them onto hook_wrap(sys_call_table[nr]) —
 * same approach as bmax121/KernelPatch's lkm/kpm/symbols.c.
 *
 * The earlier panic that pushed us to stubs was NOT inside hook_wrap at
 * all; it was the KPM's `BL hook_wrap` immediate branching into the slot
 * array (kpm loader routed every UND sym through a slot, so CALL26 reloc
 * built a PC-relative branch to the slot bytes). Fix moved to kploader.c:
 * CALL26/JUMP26 symbols now get st_value = real addr, slot path is kept
 * only for GOT-form (adrp+ldr+blr) references.
 */
#include "kphook/include/hook.h"
#include "kphook/hook_runtime.h"

static void **kpm_sys_call_table;

static int kpm_resolve_sys_call_table(void)
{
    if (!kpm_sys_call_table)
        kpm_sys_call_table = (void **)find_kernel_symbol_exact("sys_call_table");
    return kpm_sys_call_table ? 0 : -ENOENT;
}

static int kpm_fp_wrap_syscalln(int nr, int narg, void *before, void *after,
                                void *udata)
{
    if (kpm_resolve_sys_call_table())
        return -ENOENT;
    return hook_wrap(kpm_sys_call_table[nr], narg, before, after, udata);
}

static void kpm_fp_unwrap_syscalln(int nr, void *before, void *after)
{
    if (kpm_resolve_sys_call_table())
        return;
    hook_unwrap(kpm_sys_call_table[nr], before, after);
}

/*
 * KernelPatch's inline_wrap_syscalln hooks the syscall function itself (as
 * opposed to the sys_call_table slot that fp_wrap_syscalln targets). On this
 * fork we only have one hook engine (hook_wrap), so inline_* and fp_* end up
 * at the same target: sys_call_table[nr]. Matches lkm/kpm/symbols.c upstream.
 * The is_compat arg is accepted but ignored (arm64 GKI has no compat table).
 */
static int kpm_inline_wrap_syscalln(int nr, int narg, int is_compat,
                                    void *before, void *after, void *udata)
{
    (void)is_compat;
    if (kpm_resolve_sys_call_table())
        return -ENOENT;
    /* has_syscall_wrapper is always true on arm64 GKI: syscall takes pt_regs. */
    return hook_wrap(kpm_sys_call_table[nr], 1, before, after, udata);
}

static void kpm_inline_unwrap_syscalln(int nr, int is_compat,
                                       void *before, void *after)
{
    (void)is_compat;
    if (kpm_resolve_sys_call_table())
        return;
    hook_unwrap(kpm_sys_call_table[nr], before, after);
}

struct CompactAddressSymbol {
    const char *symbol_name;
    void *addr;
};

/*
 * task_struct_offset ABI — MUST match kp-kid's compiled layout
 * (kpm/KernelPatch/kernel/linux/include/linux/sched.h: struct task_struct_offset,
 * 17 x int16). Populated from the android15-6.6 DDK headers via offsetof();
 * one KO per KMI bucket, so this is generic across android15-6.6 devices
 * rather than a per-device table. Mirrors bmax121 KernelPatch 0.14
 * lkm/kpm/symbols.c. Fields the LKM cannot resolve statically stay -1.
 *
 * This is a multi-field DATA object the KPM reaches via ADRP+ADD (not a
 * pointer-variable GOT slot), so kploader must bind it directly (see
 * sukisu_compact_is_direct_data()).
 */
struct kpm_task_struct_offset {
    int16_t pid_offset, tgid_offset, thread_pid_offset, ptracer_cred_offset;
    int16_t real_cred_offset, cred_offset, comm_offset, fs_offset, files_offset;
    int16_t loginuid_offset, sessionid_offset, seccomp_offset, security_offset;
    int16_t stack_offset, tasks_offset, mm_offset, active_mm_offset;
};

static struct kpm_task_struct_offset kpm_task_struct_offset = {
    .pid_offset = offsetof(struct task_struct, pid),
    .tgid_offset = offsetof(struct task_struct, tgid),
    .thread_pid_offset = offsetof(struct task_struct, thread_pid),
    .ptracer_cred_offset = offsetof(struct task_struct, ptracer_cred),
    .real_cred_offset = offsetof(struct task_struct, real_cred),
    .cred_offset = offsetof(struct task_struct, cred),
    .comm_offset = offsetof(struct task_struct, comm),
    .fs_offset = offsetof(struct task_struct, fs),
    .files_offset = offsetof(struct task_struct, files),
    .loginuid_offset = -1,
    .sessionid_offset = -1,
    .seccomp_offset = offsetof(struct task_struct, seccomp),
    .security_offset = -1,
    .stack_offset = offsetof(struct task_struct, stack),
    .tasks_offset = offsetof(struct task_struct, tasks),
    .mm_offset = offsetof(struct task_struct, mm),
    .active_mm_offset = offsetof(struct task_struct, active_mm),
};

/* Data objects that must be bound to their real address (ADRP+ADD field
 * access) rather than wrapped in a one-pointer GOT slot. */
bool sukisu_compact_is_direct_data(const char *name)
{
    return !strcmp(name, "task_struct_offset");
}

unsigned long sukisu_compact_find_symbol(const char *name);

static struct CompactAddressSymbol address_symbol[] = {
    { "kallsyms_lookup_name", &kallsyms_lookup_name },
    { "compact_find_symbol", &sukisu_compact_find_symbol },
    { "is_run_in_sukisu_ultra", (void *)1 },
    { "is_su_allow_uid", &sukisu_is_su_allow_uid },
    { "get_ap_mod_exclude", &sukisu_get_ap_mod_exclude },
    { "is_uid_should_umount", &sukisu_is_uid_should_umount },
    { "is_current_uid_manager", &sukisu_is_current_uid_manager },
    { "get_manager_uid", &sukisu_get_manager_uid },
    { "sukisu_set_manager_uid", &sukisu_set_manager_uid },
    { "kf_strncat", &kpm_kf_strncat },
    { "compat_copy_to_user", &kpm_compat_copy_to_user },
    { "compat_strncpy_from_user", &kpm_compat_strncpy_from_user },
    { "kf_memcpy", &kpm_kf_memcpy },
    { "kf_memset", &kpm_kf_memset },
    { "kf_memmove", &kpm_kf_memmove },
    { "kf_memcmp", &kpm_kf_memcmp },
    { "kf_strcmp", &kpm_kf_strcmp },
    { "kf_strncmp", &kpm_kf_strncmp },
    { "kf_strlen", &kpm_kf_strlen },
    { "kf_strcpy", &kpm_kf_strcpy },
    { "kf_strncpy", &kpm_kf_strncpy },
    { "kf_strchr", &kpm_kf_strchr },
    { "kf_strstr", &kpm_kf_strstr },
    { "kf_snprintf", &kpm_kf_snprintf },
    { "kf_vsnprintf", &kpm_kf_vsnprintf },
    { "copy_to_user_stack", &kpm_copy_to_user_stack },
    { "current_uid", &kpm_current_uid },
    { "task_struct_offset", &kpm_task_struct_offset },
    { "hook", &hook },
    { "unhook", &unhook },
    { "hook_wrap", &hook_wrap },
    { "hook_unwrap_remove", &hook_unwrap_remove },
    /* kp-kid uses the canonical 5-arg hook_syscalln / 3-arg unhook_syscalln
     * names; map them onto the sys_call_table(fp) shims (same ABI). */
    { "hook_syscalln", &kpm_fp_wrap_syscalln },
    { "unhook_syscalln", &kpm_fp_unwrap_syscalln },
    { "fp_wrap_syscalln", &kpm_fp_wrap_syscalln },
    { "fp_unwrap_syscalln", &kpm_fp_unwrap_syscalln },
    { "inline_wrap_syscalln", &kpm_inline_wrap_syscalln },
    { "inline_unwrap_syscalln", &kpm_inline_unwrap_syscalln },
};

/*
 * KernelPatch exposes a handful of integer-valued "symbols" (not functions,
 * not pointers) that describe the running kernel's layout — thread_size,
 * task_in_thread_info_offset, sp_el0_is_current, etc. KPMs reference these
 * as `extern int foo;` and the compiler emits `movz Xn, #G0; movk Xn, G1`
 * reloc pairs (R_AARCH64_MOVW_UABS_G*_NC) that bake the symbol VALUE
 * directly into the instruction stream.
 *
 * These need st_value = the raw integer value, NOT a slot pointer and NOT a
 * function address. GKI arm64 is always CONFIG_THREAD_INFO_IN_TASK, so sp_el0
 * holds `current` (struct task_struct *) directly and thread_info lives at
 * task offset 0; task_in_thread_info_offset is then just 0.
 */
struct CompactValueSymbol {
    const char *symbol_name;
    unsigned long value;
};

static struct CompactValueSymbol value_symbol[] = {
    { "thread_size", 16384 },               /* THREAD_SIZE on arm64 GKI */
    { "thread_info_in_task", 1 },           /* GKI arm64 */
    { "sp_el0_is_current", 1 },             /* GKI arm64 */
    { "sp_el0_is_thread_info", 0 },
    { "task_in_thread_info_offset", 0 },    /* task IS the thread_info container */
    { "stack_in_task_offset", 0 },
    { "stack_end_offset", 16 },             /* thread_info has 2 u64 then stack */
    { "has_syscall_wrapper", 1 },           /* arm64 GKI: syscall takes pt_regs */
    /* kpver is only logged by kp-kid; report KP 0.14 encoding. */
    { "kpver", 0x000e00 },
    { "has_config_compat",
#if IS_ENABLED(CONFIG_COMPAT)
      1
#else
      0
#endif
    },
    /* kver is filled at runtime from utsname (see sukisu_compact_find_value). */
    { "kver", 0 },
};

bool sukisu_compact_find_value(const char *name, unsigned long *out_value)
{
    size_t i;
    if (!strcmp(name, "kver")) {
        *out_value = kpm_runtime_kver();
        return true;
    }
    for (i = 0; i < ARRAY_SIZE(value_symbol); i++) {
        if (!strcmp(name, value_symbol[i].symbol_name)) {
            *out_value = value_symbol[i].value;
            return true;
        }
    }
    return false;
}
EXPORT_SYMBOL(sukisu_compact_find_value);

unsigned long sukisu_compact_find_symbol(const char *name)
{
    int i;
    unsigned long addr;

    for (i = 0;
         i < (sizeof(address_symbol) / sizeof(struct CompactAddressSymbol));
         i++) {
        struct CompactAddressSymbol *symbol = &address_symbol[i];

        if (strcmp(name, symbol->symbol_name) == 0)
            return (unsigned long)symbol->addr;
    }

    addr = find_kernel_symbol_exact(name);
    if (addr)
        return addr;

    return 0;
}
EXPORT_SYMBOL(sukisu_compact_find_symbol);
