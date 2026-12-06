// HLE stubs and wrappers for Tales of Innocence R (toi_psp2) on VitaRT
#include "vitart.h"
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <unordered_map>

using namespace vt;

static inline uint32_t ret0(arc_ctx *c, uint32_t v) { c->r[0] = v; return v; }
static inline float argf(arc_ctx *c, int s) {
    uint32_t b = (uint32_t)(c->d[s >> 1] >> (32 * (s & 1)));
    float f; std::memcpy(&f, &b, 4); return f;
}
static inline void retf(arc_ctx *c, float f) {
    uint32_t b; std::memcpy(&b, &f, 4);
    c->d[0] = (c->d[0] & 0xffffffff00000000ull) | b;
    c->r[0] = b;
}

// ---- SceLibc ----
VT_HLE(__cxa_set_dso_handle_main) { ret0(ctx, 0); }
VT_HLE(__aeabi_atexit) { ret0(ctx, 0); }
VT_HLE(abort) { fatal("toi_psp2 called abort()"); }
VT_HLE(memset) { std::memset(ptr<void>(ctx->r[0]), ctx->r[1] & 0xff, ctx->r[2]); }
VT_HLE(memcpy) { std::memcpy(ptr<void>(ctx->r[0]), ptr<const void>(ctx->r[1]), ctx->r[2]); }
VT_HLE(memmove) { std::memmove(ptr<void>(ctx->r[0]), ptr<const void>(ctx->r[1]), ctx->r[2]); }
VT_HLE(memcmp) { ret0(ctx, (uint32_t)std::memcmp(ptr<const void>(ctx->r[0]), ptr<const void>(ctx->r[1]), ctx->r[2])); }
VT_HLE(strlen) { ret0(ctx, (uint32_t)std::strlen(gstr(ctx->r[0]))); }
VT_HLE(strcpy) { std::strcpy(ptr<char>(ctx->r[0]), gstr(ctx->r[1])); }
VT_HLE(strncpy) { std::strncpy(ptr<char>(ctx->r[0]), gstr(ctx->r[1]), ctx->r[2]); }
VT_HLE(strcmp) { ret0(ctx, (uint32_t)std::strcmp(gstr(ctx->r[0]), gstr(ctx->r[1]))); }
VT_HLE(strncmp) { ret0(ctx, (uint32_t)std::strncmp(gstr(ctx->r[0]), gstr(ctx->r[1]), ctx->r[2])); }
VT_HLE(strcat) { std::strcat(ptr<char>(ctx->r[0]), gstr(ctx->r[1])); }
VT_HLE(strchr) {
    const char *s = gstr(ctx->r[0]);
    const char *p = std::strchr(s, (int)ctx->r[1]);
    ret0(ctx, p ? ctx->r[0] + (uint32_t)(p - s) : 0);
}
VT_HLE(strrchr) {
    const char *s = gstr(ctx->r[0]);
    const char *p = std::strrchr(s, (int)ctx->r[1]);
    ret0(ctx, p ? ctx->r[0] + (uint32_t)(p - s) : 0);
}
VT_HLE(strstr) {
    const char *s = gstr(ctx->r[0]);
    const char *p = std::strstr(s, gstr(ctx->r[1]));
    ret0(ctx, p ? ctx->r[0] + (uint32_t)(p - s) : 0);
}
VT_HLE(mspace_create) { ret0(ctx, ctx->r[0] ? ctx->r[0] : 0x30000000u); }
VT_HLE(mspace_malloc) { ret0(ctx, galloc(Pool::user, ctx->r[1] ? ctx->r[1] : 16, 16, "mspace_malloc")); }
VT_HLE(mspace_memalign) { ret0(ctx, galloc(Pool::user, ctx->r[2] ? ctx->r[2] : 16, ctx->r[1] > 16 ? ctx->r[1] : 16, "mspace_memalign")); }
VT_HLE(mspace_calloc) {
    uint32_t sz = ctx->r[1] * ctx->r[2];
    uint32_t p = galloc(Pool::user, sz ? sz : 16, 16, "mspace_calloc");
    if (sz) std::memset(ptr<void>(p), 0, sz);
    ret0(ctx, p);
}
VT_HLE(mspace_realloc) {
    uint32_t np = galloc(Pool::user, ctx->r[2] ? ctx->r[2] : 16, 16, "mspace_realloc");
    if (ctx->r[1] && ctx->r[2]) std::memcpy(ptr<void>(np), ptr<const void>(ctx->r[1]), ctx->r[2]);
    ret0(ctx, np);
}
VT_HLE(mspace_free) { ret0(ctx, 0); }
VT_HLE(malloc) { ret0(ctx, galloc(Pool::user, ctx->r[0] ? ctx->r[0] : 16, 16, "malloc")); }
VT_HLE(calloc) {
    uint32_t sz = ctx->r[0] * ctx->r[1];
    uint32_t p = galloc(Pool::user, sz ? sz : 16, 16, "calloc");
    if (sz) std::memset(ptr<void>(p), 0, sz);
    ret0(ctx, p);
}
VT_HLE(realloc) {
    uint32_t np = galloc(Pool::user, ctx->r[1] ? ctx->r[1] : 16, 16, "realloc");
    if (ctx->r[0] && ctx->r[1]) std::memcpy(ptr<void>(np), ptr<const void>(ctx->r[0]), ctx->r[1]);
    ret0(ctx, np);
}
VT_HLE(free) { ret0(ctx, 0); }

// ---- SceLibm ----
VT_HLE(asinf) { retf(ctx, std::asinf(argf(ctx, 0))); }
VT_HLE(atan2f) { retf(ctx, std::atan2f(argf(ctx, 0), argf(ctx, 1))); }
VT_HLE(expf) { retf(ctx, std::expf(argf(ctx, 0))); }
VT_HLE(ceilf) { retf(ctx, std::ceilf(argf(ctx, 0))); }
VT_HLE(powf) { retf(ctx, std::powf(argf(ctx, 0), argf(ctx, 1))); }

// ---- SceFios2 (sync file IO mapped to VitaRT host paths) ----
static std::unordered_map<int, FILE *> g_fios_files;
static int g_fios_next_fh = 1;
VT_HLE(sceFiosInitialize) { ret0(ctx, 0); }
VT_HLE(sceFiosTerminate) { ret0(ctx, 0); }
VT_HLE(sceFiosFileExistsSync) {
    std::string hp = vita_host_path(gstr(ctx->r[1]));
    FILE *f = std::fopen(hp.c_str(), "rb");
    if (f) std::fclose(f);
    ret0(ctx, f ? 1u : 0u);
}
VT_HLE(sceFiosFileGetSizeSync) {
    std::string hp = vita_host_path(gstr(ctx->r[1]));
    FILE *f = std::fopen(hp.c_str(), "rb");
    if (!f) { ret0(ctx, 0x80010002u); return; }
    std::fseek(f, 0, SEEK_END);
    uint64_t sz = (uint64_t)std::ftell(f);
    std::fclose(f);
    ctx->r[0] = (uint32_t)sz;
    ctx->r[1] = (uint32_t)(sz >> 32);
}
VT_HLE(sceFiosFHOpenSync) {
    std::string hp = vita_host_path(gstr(ctx->r[2]));
    FILE *f = std::fopen(hp.c_str(), "rb");
    if (!f) { ret0(ctx, 0x80010002u); return; }
    int fh = g_fios_next_fh++;
    g_fios_files[fh] = f;
    if (ctx->r[1]) wr32(ctx->r[1], (uint32_t)fh);
    ret0(ctx, 0);
}
VT_HLE(sceFiosFHReadSync) {
    auto it = g_fios_files.find((int)ctx->r[1]);
    if (it == g_fios_files.end()) { ret0(ctx, 0x80010009u); return; }
    uint32_t len = ctx->r[3];
    commit_range(ctx->r[2], len);
    size_t n = std::fread(ptr<void>(ctx->r[2]), 1, len, it->second);
    ctx->r[0] = (uint32_t)n;
    ctx->r[1] = 0;
}
VT_HLE(sceFiosFHGetSizeSync) {
    auto it = g_fios_files.find((int)ctx->r[0]);
    if (it == g_fios_files.end()) { ret0(ctx, 0); return; }
    long cur = std::ftell(it->second);
    std::fseek(it->second, 0, SEEK_END);
    uint64_t sz = (uint64_t)std::ftell(it->second);
    std::fseek(it->second, cur, SEEK_SET);
    ctx->r[0] = (uint32_t)sz;
    ctx->r[1] = (uint32_t)(sz >> 32);
}
VT_HLE(sceFiosFHSeek) {
    auto it = g_fios_files.find((int)ctx->r[0]);
    if (it == g_fios_files.end()) { ret0(ctx, 0x80010009u); return; }
    int64_t off = (int64_t)((uint64_t)ctx->r[2] | ((uint64_t)ctx->r[3] << 32));
    int whence = (int)ctx->r[4];
    std::fseek(it->second, (long)off, whence == 1 ? SEEK_CUR : whence == 2 ? SEEK_END : SEEK_SET);
    uint64_t pos = (uint64_t)std::ftell(it->second);
    ctx->r[0] = (uint32_t)pos;
    ctx->r[1] = (uint32_t)(pos >> 32);
}
VT_HLE(sceFiosFHCloseSync) {
    auto it = g_fios_files.find((int)ctx->r[1]);
    if (it != g_fios_files.end()) { std::fclose(it->second); g_fios_files.erase(it); }
    ret0(ctx, 0);
}
VT_HLE(sceFiosOpIsDone) { ret0(ctx, 1); }
VT_HLE(sceFiosOpWait) { ret0(ctx, 0); }
VT_HLE(sceFiosOpGetActualCount) { ctx->r[0] = 0; ctx->r[1] = 0; }
VT_HLE(sceFiosOpCancel) { ret0(ctx, 0); }

// ---- Misc Display / Kernel CB / GXM ----
VT_HLE(sceDisplayGetRefreshRate) { if (ctx->r[0]) { float hz = 59.94f; std::memcpy(ptr<void>(ctx->r[0]), &hz, 4); } ret0(ctx, 0); }
VT_HLE(sceDisplayWaitVblankStartCB) { ret0(ctx, 0); }
VT_HLE(sceDisplayWaitVblankStartMultiCB) { ret0(ctx, 0); }
VT_HLE(sceKernelLockMutexCB) { ret0(ctx, 0); }
VT_HLE(sceKernelLockLwMutexCB) { ret0(ctx, 0); }
VT_HLE(sceKernelWaitThreadEndCB) { ret0(ctx, 0); }
VT_HLE(sceKernelWaitEventFlagCB) { ret0(ctx, 0); }
VT_HLE(sceGxmDisplayQueueFinish) { ret0(ctx, 0); }

// ---- Auto-generated stubs for remaining toi_psp2 imports ----

VT_HLE(sceTouchEnableTouchForce) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceTouch::sceTouchEnableTouchForce"); } ret0(ctx, 0); }
VT_HLE(sceSystemGestureInitializePrimitiveTouchRecognizer) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSystemGesture::sceSystemGestureInitializePrimitiveTouchRecognizer"); } ret0(ctx, 0); }
VT_HLE(sceSystemGestureFinalizePrimitiveTouchRecognizer) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSystemGesture::sceSystemGestureFinalizePrimitiveTouchRecognizer"); } ret0(ctx, 0); }
VT_HLE(sceGxmRenderTargetGetDriverMemBlock) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceGxm::sceGxmRenderTargetGetDriverMemBlock"); } ret0(ctx, 0); }
VT_HLE(sceGxmTextureGetMipmapCountUnsafe) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceGxm::sceGxmTextureGetMipmapCountUnsafe"); } ret0(ctx, 0); }
VT_HLE(sceGxmTextureSetUAddrModeSafe) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceGxm::sceGxmTextureSetUAddrModeSafe"); } ret0(ctx, 0); }
VT_HLE(sceGxmSetVertexUniformBuffer) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceGxm::sceGxmSetVertexUniformBuffer"); } ret0(ctx, 0); }
VT_HLE(sceGxmSetBackPolygonMode) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceGxm::sceGxmSetBackPolygonMode"); } ret0(ctx, 0); }
VT_HLE(sceGxmTextureSetVAddrModeSafe) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceGxm::sceGxmTextureSetVAddrModeSafe"); } ret0(ctx, 0); }
VT_HLE(sceFontDoneLib) { static bool once; if (!once) { once = true; logf("vitart-toir: stub ScePgf::sceFontDoneLib"); } ret0(ctx, 0); }
VT_HLE(sceFontNewLib) { static bool once; if (!once) { once = true; logf("vitart-toir: stub ScePgf::sceFontNewLib"); } ret0(ctx, 0); }
VT_HLE(sceFontClose) { static bool once; if (!once) { once = true; logf("vitart-toir: stub ScePgf::sceFontClose"); } ret0(ctx, 0); }
VT_HLE(sceFontGetCharInfo) { static bool once; if (!once) { once = true; logf("vitart-toir: stub ScePgf::sceFontGetCharInfo"); } ret0(ctx, 0); }
VT_HLE(sceFontFlush) { static bool once; if (!once) { once = true; logf("vitart-toir: stub ScePgf::sceFontFlush"); } ret0(ctx, 0); }
VT_HLE(sceFontFindOptimumFont) { static bool once; if (!once) { once = true; logf("vitart-toir: stub ScePgf::sceFontFindOptimumFont"); } ret0(ctx, 0); }
VT_HLE(sceFontGetNumFontList) { static bool once; if (!once) { once = true; logf("vitart-toir: stub ScePgf::sceFontGetNumFontList"); } ret0(ctx, 0); }
VT_HLE(sceFontGetCharGlyphImage) { static bool once; if (!once) { once = true; logf("vitart-toir: stub ScePgf::sceFontGetCharGlyphImage"); } ret0(ctx, 0); }
VT_HLE(sceFontOpenUserMemory) { static bool once; if (!once) { once = true; logf("vitart-toir: stub ScePgf::sceFontOpenUserMemory"); } ret0(ctx, 0); }
VT_HLE(sceFontOpen) { static bool once; if (!once) { once = true; logf("vitart-toir: stub ScePgf::sceFontOpen"); } ret0(ctx, 0); }
VT_HLE(sceFontGetFontList) { static bool once; if (!once) { once = true; logf("vitart-toir: stub ScePgf::sceFontGetFontList"); } ret0(ctx, 0); }
VT_HLE(sceFontGetCharGlyphImage_Clip) { static bool once; if (!once) { once = true; logf("vitart-toir: stub ScePgf::sceFontGetCharGlyphImage_Clip"); } ret0(ctx, 0); }
VT_HLE(sceFontGetFontInfo) { static bool once; if (!once) { once = true; logf("vitart-toir: stub ScePgf::sceFontGetFontInfo"); } ret0(ctx, 0); }
VT_HLE(sceFiosFHPread) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceFios2::sceFiosFHPread"); } ret0(ctx, 0); }
VT_HLE(sceFiosFHClose) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceFios2::sceFiosFHClose"); } ret0(ctx, 0); }
VT_HLE(sceFiosFHRead) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceFios2::sceFiosFHRead"); } ret0(ctx, 0); }
VT_HLE(sceFiosOpGetError) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceFios2::sceFiosOpGetError"); } ret0(ctx, 0); }
VT_HLE(sceFiosFHOpen) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceFios2::sceFiosFHOpen"); } ret0(ctx, 0); }
VT_HLE(sceFiosFHGetSize) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceFios2::sceFiosFHGetSize"); } ret0(ctx, 0); }
VT_HLE(sceFiosFHTell) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceFios2::sceFiosFHTell"); } ret0(ctx, 0); }
VT_HLE(sceFiosOpDelete) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceFios2::sceFiosOpDelete"); } ret0(ctx, 0); }
VT_HLE(sceSasGetEndState) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSas::sceSasGetEndState"); } ret0(ctx, 0); }
VT_HLE(sceSasSetVolume) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSas::sceSasSetVolume"); } ret0(ctx, 0); }
VT_HLE(sceSasGetNeededMemorySize) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSas::sceSasGetNeededMemorySize"); } ret0(ctx, 0); }
VT_HLE(sceSasSetADSR) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSas::sceSasSetADSR"); } ret0(ctx, 0); }
VT_HLE(sceSasSetVoice) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSas::sceSasSetVoice"); } ret0(ctx, 0); }
VT_HLE(sceSasSetPitch) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSas::sceSasSetPitch"); } ret0(ctx, 0); }
VT_HLE(sceSasSetOutputmode) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSas::sceSasSetOutputmode"); } ret0(ctx, 0); }
VT_HLE(sceSasSetEffectVolume) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSas::sceSasSetEffectVolume"); } ret0(ctx, 0); }
VT_HLE(sceSasSetPause) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSas::sceSasSetPause"); } ret0(ctx, 0); }
VT_HLE(sceSasSetKeyOff) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSas::sceSasSetKeyOff"); } ret0(ctx, 0); }
VT_HLE(sceSasCore) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSas::sceSasCore"); } ret0(ctx, 0); }
VT_HLE(sceSasInitWithGrain) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSas::sceSasInitWithGrain"); } ret0(ctx, 0); }
VT_HLE(sceSasSetEffect) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSas::sceSasSetEffect"); } ret0(ctx, 0); }
VT_HLE(sceSasSetEffectParam) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSas::sceSasSetEffectParam"); } ret0(ctx, 0); }
VT_HLE(sceSasExit) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSas::sceSasExit"); } ret0(ctx, 0); }
VT_HLE(sceSasSetKeyOn) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSas::sceSasSetKeyOn"); } ret0(ctx, 0); }
VT_HLE(sceSasSetEffectType) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSas::sceSasSetEffectType"); } ret0(ctx, 0); }
VT_HLE(sceSasSetSimpleADSR) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSas::sceSasSetSimpleADSR"); } ret0(ctx, 0); }
VT_HLE(sceSasSetNoise) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceSas::sceSasSetNoise"); } ret0(ctx, 0); }
VT_HLE(sceAudiodecInitLibrary) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceAudiodecUser::sceAudiodecInitLibrary"); } ret0(ctx, 0); }
VT_HLE(sceAudiodecTermLibrary) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceAudiodecUser::sceAudiodecTermLibrary"); } ret0(ctx, 0); }
VT_HLE(sceAudiodecCreateDecoder) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceAudiodecUser::sceAudiodecCreateDecoder"); } ret0(ctx, 0); }
VT_HLE(sceAudiodecDecode) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceAudiodecUser::sceAudiodecDecode"); } ret0(ctx, 0); }
VT_HLE(sceAudiodecDeleteDecoder) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceAudiodecUser::sceAudiodecDeleteDecoder"); } ret0(ctx, 0); }
VT_HLE(sceAudiodecClearContext) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceAudiodecUser::sceAudiodecClearContext"); } ret0(ctx, 0); }
VT_HLE(sceAvcdecDecodeFlush) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceVideodecUser::sceAvcdecDecodeFlush"); } ret0(ctx, 0); }
VT_HLE(sceVideodecTermLibrary) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceVideodecUser::sceVideodecTermLibrary"); } ret0(ctx, 0); }
VT_HLE(sceAvcdecDeleteDecoder) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceVideodecUser::sceAvcdecDeleteDecoder"); } ret0(ctx, 0); }
VT_HLE(sceAvcdecDecodeStop) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceVideodecUser::sceAvcdecDecodeStop"); } ret0(ctx, 0); }
VT_HLE(sceAvcdecQueryDecoderMemSize) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceVideodecUser::sceAvcdecQueryDecoderMemSize"); } ret0(ctx, 0); }
VT_HLE(sceAvcdecDecode) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceVideodecUser::sceAvcdecDecode"); } ret0(ctx, 0); }
VT_HLE(sceAvcdecCreateDecoder) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceVideodecUser::sceAvcdecCreateDecoder"); } ret0(ctx, 0); }
VT_HLE(sceVideodecInitLibrary) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceVideodecUser::sceVideodecInitLibrary"); } ret0(ctx, 0); }
VT_HLE(sceSaveDataDialogContinue) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceCommonDialog::sceSaveDataDialogContinue"); } ret0(ctx, 0); }
VT_HLE(sceSaveDataDialogTerm) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceCommonDialog::sceSaveDataDialogTerm"); } ret0(ctx, 0); }
VT_HLE(sceSaveDataDialogSubClose) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceCommonDialog::sceSaveDataDialogSubClose"); } ret0(ctx, 0); }
VT_HLE(sceSaveDataDialogFinish) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceCommonDialog::sceSaveDataDialogFinish"); } ret0(ctx, 0); }
VT_HLE(sceSaveDataDialogGetStatus) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceCommonDialog::sceSaveDataDialogGetStatus"); } ret0(ctx, 0); }
VT_HLE(sceSaveDataDialogGetResult) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceCommonDialog::sceSaveDataDialogGetResult"); } ret0(ctx, 0); }
VT_HLE(sceSaveDataDialogGetSubStatus) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceCommonDialog::sceSaveDataDialogGetSubStatus"); } ret0(ctx, 0); }
VT_HLE(sceCommonDialogSetConfigParam) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceCommonDialog::sceCommonDialogSetConfigParam"); } ret0(ctx, 0); }
VT_HLE(sceSaveDataDialogInit) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceCommonDialog::sceSaveDataDialogInit"); } ret0(ctx, 0); }
VT_HLE(sceNpCheckCallback) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceNpManager::sceNpCheckCallback"); } ret0(ctx, 0); }
VT_HLE(sceNpTrophyDestroyContext) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceNpTrophy::sceNpTrophyDestroyContext"); } ret0(ctx, 0); }
VT_HLE(sceNpTrophyGetTrophyUnlockState) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceNpTrophy::sceNpTrophyGetTrophyUnlockState"); } ret0(ctx, 0); }
VT_HLE(sceAppUtilDrmOpen) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceAppUtil::sceAppUtilDrmOpen"); } ret0(ctx, 0); }
VT_HLE(sceAppUtilDrmClose) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceAppUtil::sceAppUtilDrmClose"); } ret0(ctx, 0); }
VT_HLE(sceScreenShotSetParam) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceScreenShot::sceScreenShotSetParam"); } ret0(ctx, 0); }
VT_HLE(sceScreenShotDisable) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceScreenShot::sceScreenShotDisable"); } ret0(ctx, 0); }
VT_HLE(sceScreenShotSetOverlayImage) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceScreenShot::sceScreenShotSetOverlayImage"); } ret0(ctx, 0); }
VT_HLE(sceScreenShotEnable) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceScreenShot::sceScreenShotEnable"); } ret0(ctx, 0); }
VT_HLE(strtok) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibc::strtok"); } ret0(ctx, 0); }
VT_HLE(mspace_malloc_stats_fast) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibc::mspace_malloc_stats_fast"); } ret0(ctx, 0); }
VT_HLE(mspace_destroy) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibc::mspace_destroy"); } ret0(ctx, 0); }
VT_HLE(__cxa_atexit) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibc::__cxa_atexit"); } ret0(ctx, 0); }
VT_HLE(srand) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibc::srand"); } ret0(ctx, 0); }
VT_HLE(sprintf) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibc::sprintf"); } ret0(ctx, 0); }
VT_HLE(exit) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibc::exit"); } ret0(ctx, 0); }
VT_HLE(mspace_malloc_stats) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibc::mspace_malloc_stats"); } ret0(ctx, 0); }
VT_HLE(abs) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibc::abs"); } ret0(ctx, 0); }
VT_HLE(printf) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibc::printf"); } ret0(ctx, 0); }
VT_HLE(snprintf) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibc::snprintf"); } ret0(ctx, 0); }
VT_HLE(qsort) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibc::qsort"); } ret0(ctx, 0); }
VT_HLE(fprintf) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibc::fprintf"); } ret0(ctx, 0); }
VT_HLE(vprintf) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibc::vprintf"); } ret0(ctx, 0); }
VT_HLE(_FSin) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibm::_FSin"); } ret0(ctx, 0); }
VT_HLE(fabsf) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibm::fabsf"); } ret0(ctx, 0); }
VT_HLE(sqrtf) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibm::sqrtf"); } ret0(ctx, 0); }
VT_HLE(floorf) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibm::floorf"); } ret0(ctx, 0); }
VT_HLE(_ZNSt8bad_castD1Ev) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibstdcxx::_ZNSt8bad_castD1Ev"); } ret0(ctx, 0); }
VT_HLE(_ZNSt10bad_typeidD1Ev) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibstdcxx::_ZNSt10bad_typeidD1Ev"); } ret0(ctx, 0); }
VT_HLE(_ZNSt8bad_castC1Ev) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibstdcxx::_ZNSt8bad_castC1Ev"); } ret0(ctx, 0); }
VT_HLE(__cxa_allocate_exception) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibstdcxx::__cxa_allocate_exception"); } ret0(ctx, 0); }
VT_HLE(_ZNSt10bad_typeidC1Ev) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibstdcxx::_ZNSt10bad_typeidC1Ev"); } ret0(ctx, 0); }
VT_HLE(_ZNKSt9type_info4nameEv) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibstdcxx::_ZNKSt9type_info4nameEv"); } ret0(ctx, 0); }
VT_HLE(_ZNKSt9type_infoeqERKS_) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibstdcxx::_ZNKSt9type_infoeqERKS_"); } ret0(ctx, 0); }
VT_HLE(__cxa_throw) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibstdcxx::__cxa_throw"); } ret0(ctx, 0); }
VT_HLE(sceKernelCreateTimer) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceLibKernel::sceKernelCreateTimer"); } ret0(ctx, 0); }
VT_HLE(ksceKernelGetThreadCurrentPriority) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceThreadmgr::ksceKernelGetThreadCurrentPriority"); } ret0(ctx, 0); }
VT_HLE(ksceKernelExitThread) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceThreadmgr::ksceKernelExitThread"); } ret0(ctx, 0); }
VT_HLE(ksceKernelExitDeleteThread) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceThreadmgr::ksceKernelExitDeleteThread"); } ret0(ctx, 0); }
VT_HLE(sceKernelGetTimerTimeWide) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceThreadmgr::sceKernelGetTimerTimeWide"); } ret0(ctx, 0); }
VT_HLE(sceKernelStartTimer) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceThreadmgr::sceKernelStartTimer"); } ret0(ctx, 0); }
VT_HLE(ksceKernelDelayThread) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceThreadmgr::ksceKernelDelayThread"); } ret0(ctx, 0); }
VT_HLE(sceKernelStopTimer) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceThreadmgr::sceKernelStopTimer"); } ret0(ctx, 0); }
VT_HLE(ksceKernelDelayThreadCB) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceThreadmgr::ksceKernelDelayThreadCB"); } ret0(ctx, 0); }
VT_HLE(sceKernelDeleteTimer) { static bool once; if (!once) { once = true; logf("vitart-toir: stub SceThreadmgr::sceKernelDeleteTimer"); } ret0(ctx, 0); }
