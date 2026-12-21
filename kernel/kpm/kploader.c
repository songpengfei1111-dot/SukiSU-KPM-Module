/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * Ported from KernelPatch kernel/patch/module/module.c (bmax121, GPL-2).
 * Real KPM ELF loader: layout -> alloc exec memory -> resolve symbols ->
 * apply relocations -> call .kpm.init.
 *
 * Environment adaptations for building inside the kernelsu.ko module:
 *   kp_malloc_exec/kp_free_exec  -> module_alloc / module_memfree
 *   symbol_lookup_name           -> sukisu_compact_find_symbol (kpm/compact.c)
 *   logk*                        -> pr_info/pr_err
 *   flush_icache_all             -> inline "ic ialluis" sequence
 *   file read (vfs_llseek)       -> filp_open + i_size + kernel_read loop
 */

#include <linux/kernel.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/string.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/list.h>
#include <linux/spinlock.h>
#include <linux/rcupdate.h>
#include <linux/delay.h>
#include <linux/uaccess.h>
#include <linux/mm.h>
#include <linux/moduleloader.h>
#include <asm/elf.h>
#include <asm/cacheflush.h>
#include <uapi/linux/elf.h>
#include <uapi/linux/fs.h>

#include "kploader.h"
#include "kplo.h"
#include "compact.h"
#include "infra/symbol_resolver.h"

#define SZ_128M 0x08000000

#define align(X) ALIGN(X, PAGE_SIZE)

#ifndef ARCH_SHF_SMALL
#define ARCH_SHF_SMALL 0
#endif

#define logkd(fmt, ...) pr_info("kpm: " fmt, ##__VA_ARGS__)
#define logke(fmt, ...) pr_err("kpm: " fmt, ##__VA_ARGS__)
#define logkfd(fmt, ...) pr_info("kpm: " fmt, ##__VA_ARGS__)
#define logkfe(fmt, ...) pr_err("kpm: " fmt, ##__VA_ARGS__)
#define logkfi(fmt, ...) pr_info("kpm: " fmt, ##__VA_ARGS__)

/*
 * r11 pstore: kallsyms_lookup_name("printk") returned a misaligned
 * alias/thunk interior (0x...0c) -> bl landed mid-instruction -> panic
 * in hello_init. Kernel symbols must resolve through the .cfi_jt trampoline
 * first (aligned, bti c, direct branch to the real body), which is exactly
 * what the resolver below does. Our own KP env symbols (kpver etc.) live in
 * the compact table and are not in kallsyms at all.
 */
static inline unsigned long symbol_lookup_name(const char *name)
{
    unsigned long addr = (unsigned long)ksu_resolve_symbol_for_functable_hook(name);
    if (addr)
        return addr;
    addr = sukisu_compact_find_symbol(name);
    if (addr)
        return addr;
    /* GKI names the module-visible printk entry _printk. */
    if (!strcmp(name, "printk"))
        return (unsigned long)ksu_resolve_symbol_for_functable_hook("_printk");
    return 0;
}

/*
 * module_alloc/module_memfree are not exported on arm64 5.10 (no CRC in
 * Module.symvers -> insmod would fail with unknown symbol), so resolve
 * them from kallsyms at runtime like the rest of the unexported symbols.
 */
static void *(*pfn_module_alloc)(unsigned long);
static void (*pfn_module_memfree)(void *);
static int (*pfn_set_memory_x)(unsigned long addr, int numpages);

static void kp_execmem_resolve(void)
{
    if (!pfn_module_alloc)
        pfn_module_alloc = (void *)find_kernel_symbol_exact("module_alloc");
    if (!pfn_module_memfree)
        pfn_module_memfree = (void *)find_kernel_symbol_exact("module_memfree");
    if (!pfn_set_memory_x)
        pfn_set_memory_x = (void *)find_kernel_symbol_exact("set_memory_x");
}

#ifndef __nocfi
#define __nocfi __attribute__((no_sanitize("cfi")))
#endif

unsigned long __nocfi kp_remote_call4(void *fn, unsigned long a0, unsigned long a1,
                                      unsigned long a2, unsigned long a3)
{
    register unsigned long x0 __asm__("x0") = a0;
    register unsigned long x1 __asm__("x1") = a1;
    register unsigned long x2 __asm__("x2") = a2;
    register unsigned long x3 __asm__("x3") = a3;
    __asm__ volatile(
        "blr %[fn]"
        : "+r"(x0), "+r"(x1), "+r"(x2), "+r"(x3)
        : [fn] "r"(fn)
        : "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12",
          "x13", "x14", "x15", "x16", "x17", "lr", "cc", "memory");
    /* note: no "x18" in the clobber list - it is -ffixed (shadow call
     * stack pointer) and newer clang rejects reserved regs in clobbers */
    return x0;
}

static inline void *kp_malloc_exec(unsigned int size)
{
    kp_execmem_resolve();
    if (!pfn_module_alloc) {
        pr_err("kpm: module_alloc unresolved\n");
        return NULL;
    }
    pr_info("kpm: calling module_alloc(%x) at %px\n", size, (void *)pfn_module_alloc);
    return (void *)kp_remote_call4((void *)pfn_module_alloc, size, 0, 0, 0);
}

static inline void kp_free_exec(void *ptr)
{
    if (pfn_module_memfree && ptr)
        kp_remote_call4((void *)pfn_module_memfree, (unsigned long)ptr, 0, 0, 0);
}

static inline void kp_flush_icache_all(void)
{
    /* same sequence as arm64 flush_icache_all, no export dependency */
    __asm__ __volatile__("ic ialluis" ::: "memory");
    __asm__ __volatile__("dsb nsh" ::: "memory");
    __asm__ __volatile__("isb" ::: "memory");
}

static char *next_string(char *string, unsigned long *secsize)
{
    while (string[0]) {
        string++;
        if ((*secsize)-- <= 1) return 0;
    }
    while (!string[0]) {
        string++;
        if ((*secsize)-- <= 1) return 0;
    }
    return string;
}

/* Update size with this section: return offset. */
static long get_offset(struct kpm_module *mod, unsigned int *size, Elf_Shdr *sechdr, unsigned int section)
{
    long ret = ALIGN(*size, sechdr->sh_addralign ?: 1);
    *size = ret + sechdr->sh_size;
    return ret;
}

static char *get_next_modinfo(const struct kpm_load_info *info, const char *tag, char *prev)
{
    char *p;
    unsigned int taglen = strlen(tag);
    Elf_Shdr *infosec = &info->sechdrs[info->index.info];
    unsigned long size = infosec->sh_size;
    char *modinfo = (char *)info->hdr + infosec->sh_offset;
    if (prev) {
        size -= prev - modinfo;
        modinfo = next_string(prev, &size);
    }
    for (p = modinfo; p; p = next_string(p, &size)) {
        if (strncmp(p, tag, taglen) == 0 && p[taglen] == '=') return p + taglen + 1;
    }
    return 0;
}

static char *get_modinfo(const struct kpm_load_info *info, const char *tag)
{
    return get_next_modinfo(info, tag, 0);
}

static int find_sec(const struct kpm_load_info *info, const char *name)
{
    for (int i = 1; i < info->hdr->e_shnum; i++) {
        Elf_Shdr *shdr = &info->sechdrs[i];
        if ((shdr->sh_flags & SHF_ALLOC) && strcmp(info->secstrings + shdr->sh_name, name) == 0) return i;
    }
    return 0;
}

static void *get_sh_base(struct kpm_load_info *info, const char *secname)
{
    int idx = find_sec(info, secname);
    if (!idx) return 0;
    Elf_Shdr *infosec = &info->sechdrs[idx];
    void *addr = (void *)info->hdr + infosec->sh_offset;
    return addr;
}

static unsigned long get_sh_size(struct kpm_load_info *info, const char *secname)
{
    int idx = find_sec(info, secname);
    if (!idx) return 0;
    Elf_Shdr *infosec = &info->sechdrs[idx];
    return infosec->sh_entsize;
}

static void layout_sections(struct kpm_module *mod, struct kpm_load_info *info)
{
    static unsigned long const masks[][2] = {
        /* NOTE: all executable code must be the first section in this array; otherwise modify the text_size finder in the two loops below */
        { SHF_EXECINSTR | SHF_ALLOC, ARCH_SHF_SMALL },
        { SHF_ALLOC, SHF_WRITE | ARCH_SHF_SMALL },
        { SHF_WRITE | SHF_ALLOC, ARCH_SHF_SMALL },
        { ARCH_SHF_SMALL | SHF_ALLOC, 0 }
    };

    for (int i = 0; i < info->hdr->e_shnum; i++)
        info->sechdrs[i].sh_entsize = ~0UL;

    for (int m = 0; m < sizeof(masks) / sizeof(masks[0]); ++m) {
        for (int i = 0; i < info->hdr->e_shnum; ++i) {
            Elf_Shdr *s = &info->sechdrs[i];
            if ((s->sh_flags & masks[m][0]) != masks[m][0] || (s->sh_flags & masks[m][1]) || s->sh_entsize != ~0UL)
                continue;
            s->sh_entsize = get_offset(mod, &mod->size, s, i);
        }
        switch (m) {
        case 0: /* executable */
            mod->size = align(mod->size);
            mod->text_size = mod->size;
            break;
        case 1: /* RO: text and ro-data */
            mod->size = align(mod->size);
            mod->ro_size = mod->size;
            break;
        case 2:
            break;
        case 3: /* whole */
            mod->size = align(mod->size);
            break;
        }
    }
}

static bool is_core_symbol(const Elf_Sym *src, const Elf_Shdr *sechdrs, unsigned int shnum)
{
    const Elf_Shdr *sec;
    if (src->st_shndx == SHN_UNDEF || src->st_shndx >= shnum || !src->st_name) return false;
    sec = sechdrs + src->st_shndx;
    if (!(sec->sh_flags & SHF_ALLOC) || !(sec->sh_flags & SHF_EXECINSTR)) return false;
    return true;
}

/*
 * KPMs reference kernel symbols in TWO styles that need different link-time
 * treatment, and the loader has to tell them apart by looking at HOW each
 * UND symbol is used:
 *
 *   A. Pointer-variable form. The KPM header declares the symbol as a
 *      pointer variable (`extern void (*printk)(...)`), and the compiler
 *      emits `adrp xN, sym; ldr x8, [xN, #lo12]; blr x8` — i.e. GOT-style
 *      access. Reloc types are 311/323/264/266/268/269 etc. (any ADRP /
 *      LDR_LO12 pair touching the UND sym). For this form, st_value must
 *      point at a MEMORY SLOT that holds the real address, and the slot
 *      has to sit within +/-4GB of the code (we pre-carve one at the tail
 *      of the module image).
 *
 *   B. Direct-function form. The header declares the symbol as a plain
 *      function (`hook_err_t hook_wrap(void *, int32_t, ...)`), so the
 *      compiler emits a direct `BL sym` with `R_AARCH64_CALL26` /
 *      `R_AARCH64_JUMP26`. For this form, st_value must be the REAL
 *      function entry: the BL immediate is a PC-relative branch straight
 *      to the callee. Routing it through a slot address would make the
 *      CPU execute the raw slot bytes as code (we previously crashed
 *      exactly this way: "Oops - Undefined instruction" with the Code
 *      line showing the slot pointer bytes).
 *
 * unlink.kpm mixes both — hook_wrap/unhook/fp_wrap_syscalln/current_uid/
 * compat_copy_to_user are CALL26, while printk/kf_memcpy/kallsyms_lookup_name
 * are GOT-form. The direct branch's +/-128MB range is fine because both
 * the KPM image (module_alloc) and the ko that defines the targets live
 * in the kernel module vmap, so they are within reach.
 *
 * We do a cheap pre-pass over every .rela.* belonging to the kpm to
 * record which UND symbol indices are touched by CALL26/JUMP26, then
 * simplify_symbols routes those to raw addresses instead of slots.
 */
#ifndef R_AARCH64_JUMP26
#define R_AARCH64_JUMP26 282
#endif
#ifndef R_AARCH64_CALL26
#define R_AARCH64_CALL26 283
#endif

static int collect_call26_syms(const struct kpm_load_info *info,
                               unsigned long *bitmap, unsigned int nsym)
{
    unsigned int i;
    for (i = 1; i < info->hdr->e_shnum; i++) {
        const Elf_Shdr *sh = &info->sechdrs[i];
        unsigned int infosec = sh->sh_info;
        const Elf_Rela *r;
        unsigned int n, k;

        if (sh->sh_type != SHT_RELA)
            continue;
        if (sh->sh_link != info->index.sym)
            continue;
        if (infosec >= info->hdr->e_shnum)
            continue;
        if (!(info->sechdrs[infosec].sh_flags & SHF_ALLOC))
            continue;

        r = (const Elf_Rela *)((const char *)info->hdr + sh->sh_offset);
        n = sh->sh_size / sizeof(*r);
        for (k = 0; k < n; k++) {
            unsigned long t = ELF64_R_TYPE(r[k].r_info);
            unsigned long si = ELF64_R_SYM(r[k].r_info);
            if (si >= nsym)
                continue;
            if (t == R_AARCH64_CALL26 || t == R_AARCH64_JUMP26)
                bitmap[si / BITS_PER_LONG] |= 1UL << (si % BITS_PER_LONG);
        }
    }
    return 0;
}

static int simplify_symbols(struct kpm_module *mod, struct kpm_load_info *info)
{
    Elf_Shdr *symsec = &info->sechdrs[info->index.sym];
    Elf_Sym *sym = (void *)symsec->sh_addr;
    unsigned int nsym = symsec->sh_size / sizeof(Elf_Sym);
    unsigned long secbase;
    unsigned long *call26;
    unsigned int i;
    int ret = 0;
    unsigned long addr = 0;

    call26 = kcalloc(BITS_TO_LONGS(nsym), sizeof(unsigned long), GFP_KERNEL);
    if (!call26)
        return -ENOMEM;
    collect_call26_syms(info, call26, nsym);

    for (i = 1; i < nsym; i++) {
        const char *name = info->strtab + sym[i].st_name;
        bool want_direct;

        switch (sym[i].st_shndx) {
        case SHN_COMMON:
            if (!strncmp(name, "__gnu_lto", 9)) {
                logkd("Please compile with -fno-common\n");
                ret = -ENOEXEC;
            }
            break;
        case SHN_ABS:
            break;
        case SHN_UNDEF:
            if (!sym[i].st_name)
                break;
            /* Integer-value symbols: KernelPatch exposes thread_size,
             * sp_el0_is_current, etc. as `extern int`. KPMs compiled with
             * -fno-pic emit `adrp xN, sym; ldr wN, [xN, #:lo12:sym]` to read
             * them (reloc pair 275 + LDST32/LDST64_ABS_LO12_NC). The symbol
             * value therefore needs to be a MEMORY SLOT whose CONTENTS are
             * the integer value — same storage as pointer-variable form,
             * just a different payload.
             *
             * Note: an earlier revision set st_value = raw value here on the
             * assumption KPMs used MOVW_UABS_G*_NC. Not what clang actually
             * emits in -fno-pic for `extern int`, so that version crashed in
             * apply_relocations with -ENOEXEC. */
            {
                unsigned long val;
                if (sukisu_compact_find_value(name, &val)) {
                    if (!info->ptr_slots || info->slot_used >= info->n_slots) {
                        ret = -ENOMEM;
                        break;
                    }
                    info->ptr_slots[info->slot_used] = val;
                    sym[i].st_value =
                        (unsigned long)&info->ptr_slots[info->slot_used];
                    info->slot_used++;
                    pr_info("kpm: symbol %s (value in slot) -> %px = %#lx\n",
                            name, (void *)sym[i].st_value, val);
                    break;
                }
            }
            addr = symbol_lookup_name(name);
            if (!addr) {
                logke("unknown symbol: %s\n", name);
                ret = -ENOENT;
                break;
            }
            want_direct = !!(call26[i / BITS_PER_LONG] &
                             (1UL << (i % BITS_PER_LONG)));
            /* Multi-field data objects (task_struct_offset) are reached via
             * ADRP+ADD field access and must bind to the real object, not a
             * one-pointer slot. */
            if (!want_direct && sukisu_compact_is_direct_data(name))
                want_direct = true;
            if (want_direct) {
                /* Reached only by BL imm26: KPM expects to branch to the
                 * real function entry. Do not route through a slot, or the
                 * CPU will execute the slot contents as code. */
                sym[i].st_value = addr;
                pr_info("kpm: symbol %s (CALL26) -> %px\n", name,
                        (void *)addr);
                break;
            }
            if (!info->ptr_slots || info->slot_used >= info->n_slots) {
                ret = -ENOMEM;
                break;
            }
            info->ptr_slots[info->slot_used] = addr;
            sym[i].st_value = (unsigned long)&info->ptr_slots[info->slot_used];
            info->slot_used++;
            pr_info("kpm: symbol %s -> slot %px -> %px\n", name,
                    (void *)sym[i].st_value, (void *)addr);
            break;
        default:
            secbase = info->sechdrs[sym[i].st_shndx].sh_addr;
            sym[i].st_value += secbase;
            break;
        }
        if (ret)
            break;
    }
    kfree(call26);
    return ret;
}

static int apply_relocations(struct kpm_module *mod, const struct kpm_load_info *info)
{
    int rc = 0;
    unsigned int i;
    for (i = 1; i < info->hdr->e_shnum; i++) {
        unsigned int infosec = info->sechdrs[i].sh_info;
        if (infosec >= info->hdr->e_shnum) continue;
        if (!(info->sechdrs[infosec].sh_flags & SHF_ALLOC)) continue;
        if (info->sechdrs[i].sh_type == SHT_REL) {
            rc = kpm_apply_relocate(info->sechdrs, info->strtab, info->index.sym, i, mod);
        } else if (info->sechdrs[i].sh_type == SHT_RELA) {
            rc = kpm_apply_relocate_add(info->sechdrs, info->strtab, info->index.sym, i, mod);
        }
        if (rc < 0) break;
    }
    return rc;
}

// todo: free .strtab and .symtab after relocation
static void layout_symtab(struct kpm_module *mod, struct kpm_load_info *info)
{
    Elf_Shdr *symsect = info->sechdrs + info->index.sym;
    Elf_Shdr *strsect = info->sechdrs + info->index.str;
    const Elf_Sym *src;
    unsigned int i, nsrc, ndst, strtab_size = 0;

    /* Put symbol section at end of module. */
    symsect->sh_flags |= SHF_ALLOC;
    symsect->sh_entsize = get_offset(mod, &mod->size, symsect, info->index.sym);

    src = (void *)info->hdr + symsect->sh_offset;
    nsrc = symsect->sh_size / sizeof(*src);

    /* strtab always starts with a nul, so offset 0 is the empty string. */
    strtab_size = 1;
    /* Compute total space required for the core symbols' strtab. */
    for (ndst = i = 0; i < nsrc; i++) {
        if (i == 0 || is_core_symbol(src + i, info->sechdrs, info->hdr->e_shnum)) {
            strtab_size += strlen(&info->strtab[src[i].st_name]) + 1;
            ndst++;
        }
    }

    /* Append room for core symbols at end. */
    info->symoffs = ALIGN(mod->size, symsect->sh_addralign ?: 1);
    info->stroffs = mod->size = info->symoffs + ndst * sizeof(Elf_Sym);
    mod->size += strtab_size;

    /* Put string table section at end of module. */
    strsect->sh_flags |= SHF_ALLOC;
    strsect->sh_entsize = get_offset(mod, &mod->size, strsect, info->index.str);
}

static int rewrite_section_headers(struct kpm_load_info *info)
{
    info->sechdrs[0].sh_addr = 0;
    for (int i = 1; i < info->hdr->e_shnum; i++) {
        Elf_Shdr *shdr = &info->sechdrs[i];
        if (shdr->sh_type != SHT_NOBITS && info->len < shdr->sh_offset + shdr->sh_size) {
            return -ENOEXEC;
        }
        /* Mark all sections sh_addr with their address in the temporary image. */
        shdr->sh_addr = (size_t)info->hdr + shdr->sh_offset;
    }
    return 0;
}

static int move_module(struct kpm_module *mod, struct kpm_load_info *info)
{
    logkd("alloc module size: %x\n", mod->size);
    mod->start = kp_malloc_exec(mod->size);
    if (!mod->start) {
        return -ENOMEM;
    }
    pr_info("kpm: module mem at %px\n", mod->start);
    memset(mod->start, 0, mod->size);

    /*
     * r10 pstore: el1 page fault executing at the module memory (NX).
     * module_alloc hands out NX pages; the in-kernel module loader
     * would set_memory_x at complete_formation, we bypass it -> do it
     * ourselves (kallsyms + asm caller, CFI-proof).
     */
    if (pfn_set_memory_x) {
        long xrc = (long)kp_remote_call4((void *)pfn_set_memory_x,
                                         (unsigned long)mod->start,
                                         (unsigned long)((mod->size + PAGE_SIZE - 1) >> PAGE_SHIFT),
                                         0, 0);
        pr_info("kpm: set_memory_x rc=%ld pages=%x\n", xrc,
                (unsigned int)((mod->size + PAGE_SIZE - 1) >> PAGE_SHIFT));
    } else {
        pr_err("kpm: set_memory_x unresolved, exec will fault\n");
    }

    /* Transfer each section which specifies SHF_ALLOC */
    logkd("final section addresses:\n");

    for (int i = 1; i < info->hdr->e_shnum; i++) {
        void *dest;
        Elf_Shdr *shdr = &info->sechdrs[i];
        if (!(shdr->sh_flags & SHF_ALLOC)) continue;

        dest = mod->start + shdr->sh_entsize;
        const char *sname = info->secstrings + shdr->sh_name;

        logkd("    %s %px %llx\n", sname, dest, shdr->sh_size);

        if (shdr->sh_type != SHT_NOBITS) memcpy(dest, (void *)shdr->sh_addr, shdr->sh_size);

        shdr->sh_addr = (unsigned long)dest;

        if (!mod->init && !strcmp(".kpm.init", sname)) mod->init = (mod_initcall_t *)dest;

        if (!strcmp(".kpm.ctl0", sname)) mod->ctl0 = (mod_ctl0call_t *)dest;
        if (!strcmp(".kpm.ctl1", sname)) mod->ctl1 = (mod_ctl1call_t *)dest;

        if (!mod->exit && !strcmp(".kpm.exit", sname)) mod->exit = (mod_exitcall_t *)dest;

        if (!mod->info.base && !strcmp(".kpm.info", sname)) mod->info.base = (const char *)dest;
    }
    mod->info.name = info->info.name - info->info.base + mod->info.base;
    mod->info.version = info->info.version - info->info.base + mod->info.base;

    if (info->info.license) mod->info.license = info->info.license - info->info.base + mod->info.base;
    if (info->info.author) mod->info.author = info->info.author - info->info.base + mod->info.base;
    if (info->info.description) mod->info.description = info->info.description - info->info.base + mod->info.base;

    return 0;
}

static int setup_load_info(struct kpm_load_info *info)
{
    int rc = 0;
    info->sechdrs = (void *)info->hdr + info->hdr->e_shoff;
    info->secstrings = (void *)info->hdr + info->sechdrs[info->hdr->e_shstrndx].sh_offset;

    if ((rc = rewrite_section_headers(info))) {
        logke("rewrite section error\n");
        return rc;
    }

    if (!find_sec(info, ".kpm.init") || !find_sec(info, ".kpm.exit")) {
        logke("no .kpm.init or .kpm.exit section\n");
        return -ENOEXEC;
    }

    info->index.info = find_sec(info, ".kpm.info");
    if (!info->index.info) {
        logke("no .kpm.info section\n");
        return -ENOEXEC;
    }
    info->info.base = get_sh_base(info, ".kpm.info");
    info->info.size = get_sh_size(info, ".kpm.info");

    const char *name = get_modinfo(info, "name");
    if (!name) {
        logke("module name not found\n");
        return -ENOEXEC;
    }
    info->info.name = name;
    logkd("loading module: \n");
    logkd("    name: %s\n", name);

    const char *version = get_modinfo(info, "version");
    if (!version) {
        logkd("module version not found\n");
        return -ENOEXEC;
    }
    info->info.version = version;
    logkd("    version: %s\n", version);

    const char *license = get_modinfo(info, "license");
    info->info.license = license;
    logkd("    license: %s\n", license);

    const char *author = get_modinfo(info, "author");
    info->info.author = author;
    logkd("    author: %s\n", author);
    const char *description = get_modinfo(info, "description");
    info->info.description = description;
    logkd("    description: %s\n", description);

    for (int i = 1; i < info->hdr->e_shnum; i++) {
        if (info->sechdrs[i].sh_type == SHT_SYMTAB) {
            info->index.sym = i;
            info->index.str = info->sechdrs[i].sh_link;
            info->strtab = (char *)info->hdr + info->sechdrs[info->index.str].sh_offset;
            break;
        }
    }

    if (info->index.sym == 0) {
        logkd("module has no symbols (stripped?)\n");
        return -ENOEXEC;
    }
    return 0;
}

static int elf_header_check(struct kpm_load_info *info)
{
    if (info->len <= sizeof(*(info->hdr))) return -ENOEXEC;
    if (memcmp(info->hdr->e_ident, ELFMAG, SELFMAG) || info->hdr->e_type != ET_REL || !elf_check_arch(info->hdr) ||
        info->hdr->e_shentsize != sizeof(Elf_Shdr))
        return -ENOEXEC;
    if (info->hdr->e_shoff >= info->len || (info->hdr->e_shnum * sizeof(Elf_Shdr) > info->len - info->hdr->e_shoff))
        return -ENOEXEC;
    return 0;
}

static struct kpm_module kpm_modules = { 0 };
static int kpm_loader_inited;
static spinlock_t kpm_module_lock;

void kpm_loader_init(void)
{
    if (kpm_loader_inited) return;
    INIT_LIST_HEAD(&kpm_modules.list);
    spin_lock_init(&kpm_module_lock);
    kpm_loader_inited = 1;
    logkd("loader init\n");
}

long kpm_load_module(const void *data, int len, const char *args, const char *event, void *__user reserved)
{
    struct kpm_load_info load_info = { .len = len, .hdr = data };
    struct kpm_load_info *info = &load_info;
    long rc = 0;

    kpm_loader_init();

    if ((rc = elf_header_check(info))) goto out;
    if ((rc = setup_load_info(info))) goto out;

    if (kpm_find_module(info->info.name)) {
        logkfd("%s exist\n", info->info.name);
        rc = -EEXIST;
        goto out;
    }

    struct kpm_module *mod = (struct kpm_module *)vmalloc(sizeof(struct kpm_module));
    if (!mod) return -ENOMEM;
    memset(mod, 0, sizeof(struct kpm_module));

    if (args) {
        mod->args = vmalloc(strlen(args) + 1);
        if (!mod->args) {
            rc = -ENOMEM;
            goto free1;
        }
        strcpy(mod->args, args);
    }

    layout_sections(mod, info);
    layout_symtab(mod, info);

    /*
     * Pointer slots must live INSIDE the module memory: ADRP (reloc 275)
     * has a +/-4GB range; a kmalloc slot in the linear map sits ~90TB
     * away from the module_alloc region and overflows (r13: "overflow in
     * relocation type 275").
     */
    {
        Elf_Shdr *symsec = &info->sechdrs[info->index.sym];
        Elf_Sym *sym = (void *)symsec->sh_addr;
        unsigned int n_und = 0, si;
        for (si = 1; si < symsec->sh_size / sizeof(Elf_Sym); si++) {
            if (sym[si].st_shndx == SHN_UNDEF && sym[si].st_name) n_und++;
        }
        info->n_slots = n_und;
        info->slot_off = ALIGN(mod->size, 8);
        mod->size = info->slot_off + (unsigned int)n_und * 8;
    }

    if ((rc = move_module(mod, info))) goto free;
    if (info->n_slots)
        info->ptr_slots = (unsigned long *)(mod->start + info->slot_off);
    pr_info("kpm: sections moved, resolving symbols (%u slots at +%x)\n",
            info->n_slots, info->slot_off);
    if ((rc = simplify_symbols(mod, info))) goto free;
    pr_info("kpm: symbols resolved, applying relocations\n");
    if ((rc = apply_relocations(mod, info))) goto free;

    kp_flush_icache_all();

    pr_info("kpm: calling init at %px (init=%px exit=%px)\n",
            (void *)*mod->init, (void *)mod->init, (void *)mod->exit);
    rc = (long)kp_remote_call4((void *)*mod->init, (unsigned long)mod->args,
                               (unsigned long)event, (unsigned long)reserved, 0);

    if (!rc) {
        logkfi("[%s] succeed with [%s] \n", mod->info.name, args);
        list_add_tail(&mod->list, &kpm_modules.list);
        goto out;
    } else {
        logkfi("[%s] failed with [%s] error: %d, try exit ...\n", mod->info.name, args, (int)rc);
        kp_remote_call4((void *)*mod->exit, (unsigned long)reserved, 0, 0, 0);
    }

free:
    if (mod->args) kvfree(mod->args);
    /* Same drain as unload: a failed init may already have installed hooks
     * whose callbacks live in mod->start. */
    synchronize_rcu_expedited();
    msleep(50);
    kp_free_exec(mod->start);
free1:
    kvfree(mod);
out:
    return rc;
}

// todo: lock
long kpm_unload_module(const char *name, void *__user reserved)
{
    if (!name) return -EINVAL;
    logkfe("name: %s\n", name);

    long rc = 0;
    struct kpm_module *mod;

    /* RCU read-side only protects the lookup/list; the exit call and the
     * executable-memory release below must NOT run inside this critical
     * section (they can sleep and we need a grace period afterwards). */
    rcu_read_lock();
    mod = kpm_find_module(name);
    if (!mod) {
        rcu_read_unlock();
        rc = -ENOENT;
        goto out;
    }
    list_del(&mod->list);
    rcu_read_unlock();

    pr_info("kpm-unload: calling exit for %s (exit=%px)\n", name, (void *)*mod->exit);
    rc = (long)kp_remote_call4((void *)*mod->exit, (unsigned long)reserved, 0, 0, 0);
    pr_info("kpm-unload: exit returned rc=%ld for %s\n", rc, name);

    if (mod->args) kvfree(mod->args);
    if (mod->ctl_args) kvfree(mod->ctl_args);

    /*
     * kpb_exit() restores every inline hook prologue and frees the per-hook
     * trampoline pages, but another CPU may already have entered a transit
     * and be executing a before/after callback that lives in THIS module's
     * executable image (binder/file/syscall hooks are hit constantly). Wait
     * for an RCU grace period and a short drain so those in-flight handlers
     * finish before the image is returned to module_alloc. Freeing it early
     * caused a deterministic use-after-free / hard reset on MIUI 6.6.56
     * (CFI/SCS/PAC) during hot unload.
     */
    synchronize_rcu_expedited();
    msleep(50);

    /*
     * Intentionally retain the executable KPM image (mod->start) for the rest
     * of the boot: in-flight hook callbacks may still execute here, and the
     * inline-hook handlers are not RCU-protected, so no grace period bounds
     * that window. Returning the image to module_alloc() on hot unload caused
     * a moving-use-after-free / hard reset on MIUI 6.6.56. The image is small
     * (~75 KiB); the temp-root hot-reload workflow tolerates retaining it.
     * The module is already removed from the list and `mod` metadata is freed,
     * so a later load allocates a fresh independent image.
     */
    pr_info("kpm-unload: retaining exec image %px for %s (hot-reload safety)\n",
            mod->start, name);
    /* kp_free_exec(mod->start); -- intentionally retained */
    kvfree(mod);

    logkfi("name: %s, rc: %d\n", name, (int)rc);

out:
    return rc;
}

long kpm_load_module_path(const char *path, const char *args, void *__user reserved)
{
    long rc = 0;
    logkfd("%s\n", path);
    if (!path) return -EINVAL;

    struct file *filp = filp_open(path, O_RDONLY, 0);
    if (unlikely(!filp || IS_ERR(filp))) {
        logkfe("open module: %s error\n", path);
        rc = PTR_ERR(filp);
        goto out;
    }

    loff_t len = i_size_read(file_inode(filp));
    logkfd("module size: %llx\n", len);
    if (len <= 0 || len > SZ_128M) {
        rc = -EINVAL;
        goto close;
    }

    void *data = vmalloc(len);
    if (!data) {
        rc = -ENOMEM;
        goto close;
    }
    memset(data, 0, len);

    loff_t pos = 0;
    while (pos < len) {
        ssize_t n = kernel_read(filp, (char *)data + pos, len - pos, &pos);
        if (n < 0) {
            logkfe("read module: %s error\n", path);
            rc = n;
            goto free;
        }
        if (n == 0) break;
    }

    if (pos != len) {
        logkfe("read module: %s short\n", path);
        rc = -EIO;
        goto free;
    }

    filp_close(filp, 0);
    filp = NULL;

    rc = kpm_load_module(data, len, args, "load-file", reserved);
free:
    if (filp) filp_close(filp, 0);
    kvfree(data);
    return rc;
close:
    filp_close(filp, 0);
out:
    return rc;
}

long kpm_module_control0(const char *name, const char *ctl_args, char *__user out_msg, int outlen)
{
    if (!name || !ctl_args) return -EINVAL;
    int args_len = strlen(ctl_args);
    if (args_len <= 0) return -EINVAL;

    logkfi("name %s, args: %s\n", name, ctl_args);

    long rc = 0;
    rcu_read_lock();

    struct kpm_module *mod = kpm_find_module(name);
    if (!mod) {
        rc = -ENOENT;
        goto out;
    }

    if (!mod->ctl0 || !*mod->ctl0) {
        logkfe("no ctl0\n");
        rc = -ENOSYS;
        goto out;
    }

    if (mod->ctl_args) kvfree(mod->ctl_args);

    mod->ctl_args = vmalloc(args_len + 1);
    if (!mod->ctl_args) {
        rc = -ENOMEM;
        goto out;
    }

    strcpy(mod->ctl_args, ctl_args);

    rc = (long)kp_remote_call4((void *)*mod->ctl0, (unsigned long)mod->ctl_args,
                               (unsigned long)out_msg, (unsigned long)outlen, 0);

    logkfi("name: %s, rc: %d\n", name, (int)rc);
out:
    rcu_read_unlock();
    return rc;
}

long kpm_module_control1(const char *name, void *a1, void *a2, void *a3)
{
    logkfi("name %s, a1: %px, a2: %px, a3: %px\n", name, a1, a2, a3);
    long rc = 0;
    rcu_read_lock();

    struct kpm_module *mod = kpm_find_module(name);
    if (!mod) {
        rc = -ENOENT;
        goto out;
    }

    if (!mod->ctl1 || !*mod->ctl1) {
        logkfe("no ctl1\n");
        rc = -ENOSYS;
        goto out;
    }

    rc = (long)kp_remote_call4((void *)*mod->ctl1, (unsigned long)a1,
                               (unsigned long)a2, (unsigned long)a3, 0);

    logkfi("name: %s, rc: %d\n", name, (int)rc);
out:
    rcu_read_unlock();
    return rc;
}

struct kpm_module *kpm_find_module(const char *name)
{
    struct kpm_module *pos;
    kpm_loader_init();
    list_for_each_entry(pos, &kpm_modules.list, list)
    {
        if (!strcmp(name, pos->info.name)) {
            return pos;
        }
    }
    return 0;
}

int kpm_get_module_nums(void)
{
    kpm_loader_init();
    rcu_read_lock();

    struct kpm_module *pos;
    int n = 0;
    list_for_each_entry(pos, &kpm_modules.list, list)
    {
        n++;
    }
    rcu_read_unlock();

    logkfd("%d\n", n);
    return n;
}

int kpm_list_modules(char *out_names, int size)
{
    kpm_loader_init();
    rcu_read_lock();

    struct kpm_module *pos;
    int off = 0;
    list_for_each_entry(pos, &kpm_modules.list, list)
    {
        off += snprintf(out_names + off, size - 1 - off, "%s\n", pos->info.name);
    }
    if (off > 0) out_names[off - 1] = '\0';

    rcu_read_unlock();
    return off;
}

int kpm_get_module_info(const char *name, char *out_info, int size)
{
    if (size <= 0) return 0;
    rcu_read_lock();

    struct kpm_module *mod = kpm_find_module(name);
    if (!mod) return -ENOENT;

    int sz = snprintf(out_info, size - 1,
                      "name=%s\n"
                      "version=%s\n"
                      "license=%s\n"
                      "author=%s\n"
                      "description=%s\n"
                      "args=%s\n",
                      mod->info.name, mod->info.version, mod->info.license, mod->info.author, mod->info.description,
                      mod->args);

    if (sz > 0) out_info[sz - 1] = '\0';

    rcu_read_unlock();
    return sz;
}
