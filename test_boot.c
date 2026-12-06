#define _GNU_SOURCE
#include <dlfcn.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <unistd.h>
#include "arc_host.h"

static uint8_t *g_mem;
static const char *g_last_stub = "(none)";
static uint32_t g_last_from = 0;
static void sigsegv_handler(int sig, siginfo_t *si, void *uc) {
    uintptr_t off = (uintptr_t)si->si_addr - (uintptr_t)g_mem;
    ucontext_t *u = (ucontext_t *)uc;
    Dl_info dli;
    const char *sym = (dladdr((void *)u->uc_mcontext.pc, &dli) && dli.dli_sname) ? dli.dli_sname : "?";
    uintptr_t so_off = dli.dli_fbase ? (u->uc_mcontext.pc - (uintptr_t)dli.dli_fbase) : 0;
    fprintf(stderr, "[SIGSEGV] guest_addr=0x%llx so_off=0x%llx (%s) last_stub=%s from=0x%08x\n",
            (unsigned long long)off, (unsigned long long)so_off, sym, g_last_stub, g_last_from);
    _exit(139);
}
static const arc_module_info *g_mod;

static const arc_import_entry *find_import_by_stub(uint32_t stub) {
    uint32_t s = stub & ~1u;
    for (unsigned i = 0; i < g_mod->import_count; i++) {
        if (g_mod->imports[i].stub == s) return &g_mod->imports[i];
    }
    return NULL;
}

static uint32_t g_next_vaddr = 0x20000000u;
static uint32_t g_blocks[256];
static uint32_t g_block_cnt = 1;
static uint32_t g_handle_cnt = 0x1000u;

static uint32_t guest_alloc(uint32_t sz, int zero) {
    sz = (sz + 15u) & ~15u;
    if (sz == 0) sz = 16u;
    uint32_t p = g_next_vaddr;
    g_next_vaddr += sz;
    mprotect(g_mem + (p & ~0xFFFu), ((p + sz + 0xFFFu) & ~0xFFFu) - (p & ~0xFFFu), PROT_READ | PROT_WRITE);
    if (zero) memset(g_mem + p, 0, sz);
    return p;
}

static void handle_sce(arc_ctx *ctx, const arc_import_entry *imp, uint32_t from) {
    if (!imp) { ctx->r[0] = 0; return; }
    const char *name = imp->name;
    g_last_stub = name;
    g_last_from = from;

    /* Memory & Allocator */
    if (strcmp(name, "sceKernelAllocMemBlock") == 0) {
        uint32_t sz = (ctx->r[2] + 0xFFFu) & ~0xFFFu;
        if (sz == 0) sz = 0x1000u;
        g_next_vaddr = (g_next_vaddr + 0xFFFu) & ~0xFFFu;
        uint32_t base = g_next_vaddr;
        g_next_vaddr += sz;
        mprotect(g_mem + base, sz, PROT_READ | PROT_WRITE);
        uint32_t id = g_block_cnt++;
        g_blocks[id] = base;
        printf("[MEM] AllocMemBlock id=%u base=0x%08x size=0x%x\n", id, base, sz);
        ctx->r[0] = id;
        return;
    }
    if (strcmp(name, "sceKernelGetMemBlockBase") == 0) {
        uint32_t id = ctx->r[0];
        uint32_t base = (id < 256) ? g_blocks[id] : 0;
        *(uint32_t *)(g_mem + ctx->r[1]) = base;
        printf("[MEM] GetMemBlockBase id=%u -> 0x%08x\n", id, base);
        ctx->r[0] = 0;
        return;
    }
    if (strcmp(name, "mspace_create") == 0) {
        ctx->r[0] = ctx->r[0] ? ctx->r[0] : 0x30000000u;
        return;
    }
    if (strcmp(name, "mspace_malloc") == 0 || strcmp(name, "mspace_memalign") == 0) {
        uint32_t sz = (strcmp(name, "mspace_memalign") == 0) ? ctx->r[2] : ctx->r[1];
        ctx->r[0] = guest_alloc(sz, 0);
        return;
    }
    if (strcmp(name, "mspace_calloc") == 0) {
        ctx->r[0] = guest_alloc(ctx->r[1] * ctx->r[2], 1);
        return;
    }
    if (strcmp(name, "mspace_realloc") == 0) {
        uint32_t oldp = ctx->r[1], sz = ctx->r[2];
        uint32_t np = guest_alloc(sz, 0);
        if (oldp) memcpy(g_mem + np, g_mem + oldp, sz);
        ctx->r[0] = np;
        return;
    }
    if (strcmp(name, "malloc") == 0) { ctx->r[0] = guest_alloc(ctx->r[0], 0); return; }
    if (strcmp(name, "calloc") == 0) { ctx->r[0] = guest_alloc(ctx->r[0] * ctx->r[1], 1); return; }
    if (strcmp(name, "mspace_free") == 0 || strcmp(name, "free") == 0) { ctx->r[0] = 0; return; }

    /* SceLibc string/mem */
    if (strcmp(name, "memset") == 0) { memset(g_mem + ctx->r[0], ctx->r[1] & 0xFF, ctx->r[2]); return; }
    if (strcmp(name, "memcpy") == 0 || strcmp(name, "__aeabi_memcpy") == 0 || strcmp(name, "__aeabi_memcpy4") == 0 || strcmp(name, "__aeabi_memcpy8") == 0) {
        memcpy(g_mem + ctx->r[0], g_mem + ctx->r[1], ctx->r[2]); return;
    }
    if (strcmp(name, "memmove") == 0) { memmove(g_mem + ctx->r[0], g_mem + ctx->r[1], ctx->r[2]); return; }
    if (strcmp(name, "memcmp") == 0) { ctx->r[0] = (uint32_t)memcmp(g_mem + ctx->r[0], g_mem + ctx->r[1], ctx->r[2]); return; }
    if (strcmp(name, "strlen") == 0) { ctx->r[0] = (uint32_t)strlen((const char *)(g_mem + ctx->r[0])); return; }
    if (strcmp(name, "strcpy") == 0) { strcpy((char *)(g_mem + ctx->r[0]), (const char *)(g_mem + ctx->r[1])); return; }
    if (strcmp(name, "strncpy") == 0) { strncpy((char *)(g_mem + ctx->r[0]), (const char *)(g_mem + ctx->r[1]), ctx->r[2]); return; }
    if (strcmp(name, "strcmp") == 0) { ctx->r[0] = (uint32_t)strcmp((const char *)(g_mem + ctx->r[0]), (const char *)(g_mem + ctx->r[1])); return; }
    if (strcmp(name, "strncmp") == 0) { ctx->r[0] = (uint32_t)strncmp((const char *)(g_mem + ctx->r[0]), (const char *)(g_mem + ctx->r[1]), ctx->r[2]); return; }
    if (strcmp(name, "strcat") == 0) { strcat((char *)(g_mem + ctx->r[0]), (const char *)(g_mem + ctx->r[1])); return; }

    /* SceGxm out-handle writers */
    if (strcmp(name, "sceGxmGetRenderTargetMemSize") == 0) {
        if (ctx->r[1]) *(uint32_t *)(g_mem + ctx->r[1]) = 0x10000u;
        ctx->r[0] = 0;
        return;
    }
    if (strcmp(name, "sceGxmShaderPatcherRegisterProgram") == 0) {
        if (ctx->r[2]) *(uint32_t *)(g_mem + ctx->r[2]) = guest_alloc(256, 1);
        ctx->r[0] = 0;
        return;
    }
    if (strcmp(name, "sceGxmShaderPatcherGetProgramFromId") == 0) {
        ctx->r[0] = guest_alloc(256, 1);
        return;
    }
    if (strcmp(name, "sceGxmProgramFindParameterByName") == 0) {
        ctx->r[0] = guest_alloc(64, 1);
        return;
    }
    if (strcmp(name, "sceGxmProgramParameterGetResourceIndex") == 0) {
        ctx->r[0] = 0;
        return;
    }
    if (strcmp(name, "sceGxmShaderPatcherCreateVertexProgram") == 0 ||
        strcmp(name, "sceGxmShaderPatcherCreateFragmentProgram") == 0) {
        uint32_t out_ptr = *(uint32_t *)(g_mem + ctx->r[13] + 8);
        if (out_ptr) *(uint32_t *)(g_mem + out_ptr) = guest_alloc(256, 1);
        ctx->r[0] = 0;
        return;
    }
    if (strcmp(name, "sceGxmCreateContext") == 0 || strcmp(name, "sceGxmShaderPatcherCreate") == 0 ||
        strcmp(name, "sceGxmCreateRenderTarget") == 0 || strcmp(name, "sceGxmSyncObjectCreate") == 0 ||
        strcmp(name, "sceGxmCreateDeferredContext") == 0) {
        uint32_t out_ptr = (strcmp(name, "sceGxmSyncObjectCreate") == 0) ? ctx->r[0] : ctx->r[1];
        if (out_ptr) *(uint32_t *)(g_mem + out_ptr) = guest_alloc(256, 1);
        printf("[GXM] %s -> out=0x%08x\n", name, out_ptr ? *(uint32_t *)(g_mem + out_ptr) : 0);
        ctx->r[0] = 0;
        return;
    }

    printf("[STUB_CALL] from=0x%08x -> %s::%s (nid=0x%08x) r0=0x%x r1=0x%x r2=0x%x\n",
           from, imp->lib, imp->name, imp->nid, ctx->r[0], ctx->r[1], ctx->r[2]);
    ctx->r[0] = 0;
}

static void host_import(arc_ctx *ctx, uint32_t nid, uint32_t stub) {
    handle_sce(ctx, find_import_by_stub(stub), stub);
}

static void host_dispatch_miss(arc_ctx *ctx, uint32_t target, uint32_t from) {
    const arc_import_entry *imp = find_import_by_stub(target);
    if (imp) {
        handle_sce(ctx, imp, from);
        return;
    }
    printf("[DISPATCH_MISS] target=0x%08x from=0x%08x\n", target, from);
    exit(1);
}

static void host_ret_mismatch(arc_ctx *ctx, uint32_t expected) {
    printf("[RET_MISMATCH] expected=0x%08x\n", expected);
    exit(1);
}

static void host_svc(arc_ctx *ctx, uint32_t imm, uint32_t pc) {
    printf("[SVC] imm=%u pc=0x%08x\n", imm, pc);
}

static void host_fatal(arc_ctx *ctx, uint32_t pc, const char *why) {
    printf("[FATAL] pc=0x%08x why=%s\n", pc, why ? why : "?");
    exit(1);
}

static void host_log(const char *msg) {
    printf("[LOG] %s", msg);
}

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = sigsegv_handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGSEGV, &sa, NULL);
    const char *so_path = argc > 1 ? argv[1] : "/root/.gemini/antigravity-cli/scratch/toir-android-port/libvt_toi.so";
    void *h = dlopen(so_path, RTLD_NOW);
    if (!h) { printf("dlopen failed: %s\n", dlerror()); return 1; }

    int (*p_bind)(const arc_host_api *, uint8_t *) = dlsym(h, "arc_bind");
    const arc_func_entry *(*p_table)(unsigned *) = dlsym(h, "arc_get_table");
    const arc_segment *(*p_segs)(unsigned *) = dlsym(h, "arc_get_segments");
    const arc_module_info *(*p_mod)(void) = dlsym(h, "arc_get_module");

    g_mod = p_mod();
    printf("Loaded module: %s (start=0x%08x, imports=%u)\n", g_mod->name, g_mod->module_start, g_mod->import_count);

    /* Reserve 4 GiB flat guest window (or map needed Vita ranges 0x81000000..0x83000000) */
    g_mem = mmap(NULL, 1ULL << 32, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0);
    if (g_mem == MAP_FAILED) { perror("mmap 4G"); return 1; }

    /* Commit stack (0x01000000..0x01100000) + module segments (0x81000000..0x81200000) */
    mprotect(g_mem + 0x01000000, 0x00100000, PROT_READ | PROT_WRITE);
    unsigned seg_cnt = 0;
    const arc_segment *segs = p_segs(&seg_cnt);
    for (unsigned i = 0; i < seg_cnt; i++) {
        uint32_t page_start = segs[i].vaddr & ~0xFFFu;
        uint32_t page_end = (segs[i].vaddr + segs[i].memsz + 0xFFFu) & ~0xFFFu;
        mprotect(g_mem + page_start, page_end - page_start, PROT_READ | PROT_WRITE);
        memcpy(g_mem + segs[i].vaddr, segs[i].data, segs[i].filesz);
        printf("Mapped seg[%u]: 0x%08x..0x%08x (filesz=0x%x)\n", i, segs[i].vaddr, segs[i].vaddr + segs[i].memsz, segs[i].filesz);
    }

    arc_host_api api = { ARC_HOST_ABI, host_import, host_dispatch_miss, host_ret_mismatch, host_svc, host_fatal, host_log };
    if (p_bind(&api, g_mem) != 0) { printf("arc_bind failed\n"); return 1; }

    unsigned fcnt = 0;
    const arc_func_entry *ftab = p_table(&fcnt);
    arc_func entry_fn = NULL;
    for (unsigned i = 0; i < fcnt; i++) {
        if (ftab[i].key == g_mod->module_start) { entry_fn = ftab[i].fn; break; }
    }
    if (!entry_fn) { printf("entry 0x%08x not found\n", g_mod->module_start); return 1; }

    arc_ctx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.r[13] = 0x010F0000u; /* SP */
    ctx.r[0] = 0;            /* argc */
    ctx.r[1] = 0;            /* argp */
    printf("Calling module_start (0x%08x)...\n", g_mod->module_start);
    entry_fn(&ctx);
    printf("module_start returned r0=0x%08x\n", ctx.r[0]);
    return 0;
}
