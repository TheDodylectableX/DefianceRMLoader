// -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------
// We implement all MinHook-based function hooks that intercept the game's internal asset loading pipeline and redirect file reads to loosely stored files in the mods directory.
// All offsets/RVAs below were reversed from game version 1.0.7 (defiance.exe) in IDA.
// -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------

// -- The Game's Asset Pipelines -------------------------------------------------------
// ORIGINAL PIPELINE (Files stored in bigfile.x64.dat) - Handles formats such as: (.x64.DRM | .x64.VRM | .SMF | .MUL | .RAW | .BIN | .CFG | .SCH | etc.)
//   Asynchronous loads (sub_140085410 "LoadEnqueue", used for .x64.DRM/.x64.VRM etc.) are two-level:
//     1. LoadEnqueue fills a 200-byte *queue slot* (128 slots at 0x1410AAF70, filename at +64) and looks the file up in the bigfile.
//     2. It then calls sub_140184480 ("AsldEnqueue") which builds a separate 328-byte *ASLD request* (AsldRequest below) holding the FILE*, offset and size to read.
//        sub_140184730 ("AsldProcess", run every tick) streams the request in 128KB chunks through the PacketThread; If the request's FILE* is null it fopen()s the request's
//        own filename instead and fcloses it when done (openedByEngine=1) - That's the loose file path we exploit.
//   Hook_AsldEnqueue: If a mod exists for the requested name it re-issues the request with FILE*=null, offset relative to the file and the mod's size; The engine then fopens
//   the name, Hook_FsOpen redirects that fopen into the mods folder and the engine owns/closes the handle. Hook_AsldCancel translates cancellations for redirected requests
//   (The engine cancels by the original archive (FILE*, offset, size) tuple which no longer matches a redirected request).
//   Synchronous loads (sub_140085870 "SyncRead", sub_1400859E0 "LoadFileSync") build their request inline and read straight from the archive FILE*, So they're served from
//   the mod file directly; LoadFileSync also allocates its buffer from the *mod's* size because the engine sizes it from the archive entry.
//
// REMASTER PIPELINE (Files stored in bigfilehd.dat) - Handles formats such as: (.DDS | .SRM | .LIGHT | .TRACK)
//   sub_1400FA530 ("HDResolve") pushes a ring slot (RingSlot array, 176 bytes/slot, 1024 slots, index & 0x3FF) and the AsyncFileLoadThread worker (sub_1400F28C0) reads it:
//     fseek(slot+24, slot+40) -> fread(slot+48 bytes, or the whole file when 0) -> slot+56 "HDParse" (sub_1400F9E80, worker thread) -> next tick slot+64 "HDFinalize" (sub_1400FA0B0, main thread).
//     The engine fcloses slot+24 after finalize when slot+32 (fcloseFlag) is set.
//   Hook_RingEnqueue opens the modded asset via g_GameFopen, Swaps slot+24, Sets offset=0/size=modSize and fcloseFlag=1 (Engine closes the handle via its own fclose).
//   No other state needs touching: The parse/finalize callbacks don't care where the bytes came from.
//
// -- The .LIGHT Crash (Fixed) ------------------------------------------------------------
//   Previous builds wrote 1 to a "parityFlag" byte at HDAssetObj+336 for every redirected asset. That field doesn't exist: +328 onward is a type-specific payload.
//   For .light assets +336 is the head pointer of a pool allocator; HDParse calls alloc(asset+336, size) to keep a private copy of the file and the allocator dereferenced
//   our 0x1 as a block pointer -> read at 0x1+0x20 = 0x21 -> NULL_CLASS_PTR_READ. (For DDS that byte is the low byte of the texture height and for SRM it's the "LOD0 loaded" flag;
//   Both are overwritten by the engine before use, Which is why the bogus write only blew up on .light.) The write is gone and "Was this asset loaded from a mod?" is now tracked
//   explicitly (g_HDRedirects) instead of being inferred from that byte.

// -- Persistence ---------------------------------------------------------------
//   Hook_SkinChange and Hook_CharInit (Both resolved via pattern scan) call InvalidateModdedCacheEntries() before the original to clear stale cache entries (Modded assets that were loaded
//   from the archive, e.g. before the hooks were installed) while preserving entries that were loaded from the mod. Without this; HDResolve returns cached objects and bypasses Hook_RingEnqueue.

// -- CRT Boundary Rule ---------------------------------------------------------
//   Game has a statically linked CRT. (All FILE* objects must be opened and closed by the same heap)
//   Use g_GameFopen (Resolved via pattern scan) to open and let the engine close via fcloseFlag=1 + its own fclose.
//   Never call GameFclose on a handle with fcloseFlag=1; That's a double-free (0xFEFEFEFE heap pattern -> FAST_FAIL_INVALID_ARG crash).
//   Synchronous mod reads use Win32 (CreateFileW/ReadFile) directly since no FILE* ever reaches the engine there.

// -- Startup Guard -------------------------------------------------------------
//   g_HooksReady is false until HooksInstall() completes. Hook_FsOpen checks this flag and returns immediately if false. (Preventing crashes when common_fsopen fires during MH_Initialize before g_ModsDir is set up)

// -- Update Resilience ----------------------------------------------------------
//   All hooked functions are located at runtime via byte-pattern signatures (PatternScanner.h) instead of hardcoded RVAs so a game update that merely relocates code (The common case for patches) doesn't break the loader.
//   Supporting globals (RingSlot array, CacheArr, CacheB listHead, HD archive file count, ASLD queue head, bigfile descriptor, etc.) and a few helper functions aren't scanned directly; They're derived by reading
//   RIP-relative operands at known byte offsets inside functions we've already located (See DataOffsets:: near HooksInstall()), Each one's opcode is verified first.
//   GameFclose (fclose) is read from the "call fclose" inside AsldProcess and checked against fclose's prologue; The old hardcoded RVA is only a fallback.
// -----------------------------------------------------------------------------

#define WIN32_LEAN_AND_MEAN
#include <Windows.h>
#include <MinHook.h>
#include <cstdio>
#include <string>
#include <vector>
#include <unordered_map>
#include <filesystem>
#include <algorithm>
#include <chrono>
#include <cstdint>
#include "Config.h"
#include "Hooks.h"
#include "PatternScanner.h"

namespace fs = std::filesystem;

// -- Guard Flag ----------------------------------------------------------------
// Is set to true at the end of HooksInstall(); otherwise Hook_FsOpen bails out to prevent crashes when common_fsopen runs during MinHook's initialization/hook creation before g_ModsDir is populated.
// This is to avoid crashing when a user has the mod loader installed but no mods installed therefore it crashes both the loader and the game.
static bool g_HooksReady = false;

// ----------------
// SLOT STRUCTURES
// ----------------
#pragma pack(push, 1)

// Original pipeline ASLD request (328-byte pool nodes, singly-linked list sorted by priority; head resolved via DataOffsets::AsldListHeadOffset).
// Built by sub_140184480 (AsldEnqueue) and inline by sub_140085870 (SyncRead), Driven by sub_140184730 (AsldProcess). Only the fields we read are named.
struct AsldRequest {
    AsldRequest* next;           // +0
    int32_t      id;             // +8   | Unique per request; Used to tell a recycled node apart from the one we tracked
    uint8_t      _pad0[12];      // +12 .. +23 (+16 = read cursor relative to offset)
    int32_t      cancelled;      // +24  | 1 = cancel requested
    uint8_t      _pad1[32];      // +28 .. +59 (bytes read, chunk size, staging buffer, etc.)
    int32_t      state;          // +60  | 0: not started | 1: reading | 2: waiting on a chunk | 3: done
    uint8_t      openedByEngine; // +64  | 1 = The processor fopen()ed fileName itself and will fclose it
    char         fileName[131];  // +65  | fopen target when file == null
    int32_t      priority;       // +196
    FILE*        file;           // +200 | null -> processor fopens fileName
    uint8_t      _pad2[8];       // +208 .. +215
    int64_t      size;           // +216
    int64_t      offset;         // +224
    void*        doneCb;         // +232
    void*        streamCb;       // +240 | Optional chunk consumer (e.g. the .x64.VRM parser)
    void*        cancelCb;       // +248
    void*        streamCtx;      // +256
    void*        ctx;            // +264 | For LoadEnqueue: The queue slot
    int32_t      memType;        // +272
    uint8_t      _pad3[12];      // +276 .. +287
    void*        dest;           // +288 | Destination buffer (allocated by the processor when no streamCb)
};

static_assert(offsetof(AsldRequest, id)             == 8,   "AsldRequest::id");
static_assert(offsetof(AsldRequest, cancelled)      == 24,  "AsldRequest::cancelled");
static_assert(offsetof(AsldRequest, state)          == 60,  "AsldRequest::state");
static_assert(offsetof(AsldRequest, openedByEngine) == 64,  "AsldRequest::openedByEngine");
static_assert(offsetof(AsldRequest, fileName)       == 65,  "AsldRequest::fileName");
static_assert(offsetof(AsldRequest, priority)       == 196, "AsldRequest::priority");
static_assert(offsetof(AsldRequest, file)           == 200, "AsldRequest::file");
static_assert(offsetof(AsldRequest, size)           == 216, "AsldRequest::size");
static_assert(offsetof(AsldRequest, offset)         == 224, "AsldRequest::offset");
static_assert(offsetof(AsldRequest, doneCb)         == 232, "AsldRequest::doneCb");
static_assert(offsetof(AsldRequest, ctx)            == 264, "AsldRequest::ctx");
static_assert(offsetof(AsldRequest, memType)        == 272, "AsldRequest::memType");
static_assert(offsetof(AsldRequest, dest)           == 288, "AsldRequest::dest");

// bigfile.x64.dat / bigfilehd.dat directory entry (24 bytes) as returned by the engine's lookup (sub_140002890).
struct BigfileEntry {
    uint64_t size;           // +0
    uint64_t offset;         // +8
    uint64_t compressedSize; // +16 | Always 0 in the shipped 1.0.7 archives
};

static_assert(sizeof(BigfileEntry) == 24, "BigfileEntry size");

// HD ring buffer slot (176 bytes each, 1024 slots, index & 0x3FF).
// Base address resolved at runtime via pattern scan (See DataOffsets::RingSlotArrayOffset).
struct RingSlot {
    uint8_t  _pad0[16];      // +0  .. +15 (+0 = Read buffer pool allocator)
    int32_t  ringSeq;        // +16 | Sequence number returned by RingEnqueue
    uint8_t  skipFlag;       // +20 | 1 = Cancelled; Worker skips the read, Tick calls cancelCb
    uint8_t  _pad1[3];       // +21 .. +23
    FILE*    fileHandle;     // +24 | Archive FILE* (Shared, Never closed) or a loose fopen()ed one (We swap this one)
    uint8_t  fcloseFlag;     // +32 | 1 = Tick fcloses fileHandle after finalize
    uint8_t  _pad2[7];       // +33 .. +39
    uint64_t fileOffset;     // +40 | Seek target (0 = Read from start)
    uint64_t fileSize;       // +48 | Bytes to read (0 = Worker measures the whole file)
    void*    parseCb;        // +56 | HDParse (Worker thread)
    void*    finalizeCb;     // +64 | HDFinalize (Main thread)
    void*    cancelCb;       // +72
    int64_t  assetObjPtr;    // +80
    uint64_t readSize;       // +88 | Filled in by the worker
    void*    readBuffer;     // +96 | Filled in by the worker
    uint8_t  completionFlag; // +104
    char     nameString[71]; // +105 .. +175
};

static_assert(offsetof(RingSlot, ringSeq)        == 16,  "RingSlot::ringSeq");
static_assert(offsetof(RingSlot, skipFlag)       == 20,  "RingSlot::skipFlag");
static_assert(offsetof(RingSlot, fileHandle)     == 24,  "RingSlot::fileHandle");
static_assert(offsetof(RingSlot, fcloseFlag)     == 32,  "RingSlot::fcloseFlag");
static_assert(offsetof(RingSlot, fileOffset)     == 40,  "RingSlot::fileOffset");
static_assert(offsetof(RingSlot, fileSize)       == 48,  "RingSlot::fileSize");
static_assert(offsetof(RingSlot, parseCb)        == 56,  "RingSlot::parseCb");
static_assert(offsetof(RingSlot, finalizeCb)     == 64,  "RingSlot::finalizeCb");
static_assert(offsetof(RingSlot, assetObjPtr)    == 80,  "RingSlot::assetObjPtr");
static_assert(offsetof(RingSlot, readSize)       == 88,  "RingSlot::readSize");
static_assert(offsetof(RingSlot, readBuffer)     == 96,  "RingSlot::readBuffer");
static_assert(offsetof(RingSlot, completionFlag) == 104, "RingSlot::completionFlag");
static_assert(offsetof(RingSlot, nameString)     == 105, "RingSlot::nameString");
static_assert(sizeof(RingSlot)                   == 176, "RingSlot size");

// HD asset object (32592-byte pool objects) - Partial layout; Only fields we access.
// Everything from +328 onward is a per-type payload written by HDParse/HDFinalize, Never write to it:
//   DDS   : +328 u8 valid | +332 u32 width | +336 u32 height | +340 u32 mipCount | +344 u32 format | +360 pixel data ptr | +368 GPU texture
//   SRM   : +328 i32 lodCount | +336 LOD[3] (10752 bytes each; First byte = "LOD loaded")
//   LIGHT : +328 u8 parsedOk | +336 pool allocator {block*, size} holding a private copy of the file | +352 parsed light data
//   TRACK : +328 pool allocator {block*, size} | +344 parsed comic book track data (comicbooktrack/*.track)
enum HDAssetType : int32_t { HD_DDS = 0, HD_SRM = 1, HD_LIGHT = 2, HD_TRACK = 3 };

// State values written to HDAssetObj::state by the engine.
enum HDAssetState : int32_t { HD_FREE = 0, HD_QUEUED = 1, HD_PARSED = 2, HD_FAILED = 3, HD_READY = 4 };

struct HDAssetObj {
    int32_t  assetType;      // +0  | HDAssetType
    int32_t  seqLoadId;      // +4  | New value per load; 0 once the object is released to the pool
    int32_t  crc32Hash;      // +8
    int32_t  hashIndex;      // +12 | Index into the bigfilehd.dat directory / CacheArr, -1 = Loose file
    int32_t  refCount;       // +16
    int32_t  state;          // +20 | HDAssetState
    int32_t  ringDispatchId; // +24
    uint8_t  _pad0[20];      // +28 .. +47
    int64_t  freeNext;       // +48 | Free list link (While released)
    int64_t  nextPtr;        // +56 | "Cache B": List of every allocated object (Used for loose-file lookups)
    uint8_t  _pad0b[4];      // +64 .. +67
    char     name[260];      // +68 .. +327
    uint8_t  payload[8];     // +328 | Per-type, see above
};

static_assert(offsetof(HDAssetObj, seqLoadId)     == 4,   "HDAssetObj::seqLoadId");
static_assert(offsetof(HDAssetObj, crc32Hash)     == 8,   "HDAssetObj::crc32Hash");
static_assert(offsetof(HDAssetObj, hashIndex)     == 12,  "HDAssetObj::hashIndex");
static_assert(offsetof(HDAssetObj, state)         == 20,  "HDAssetObj::state");
static_assert(offsetof(HDAssetObj, nextPtr)       == 56,  "HDAssetObj::nextPtr");
static_assert(offsetof(HDAssetObj, name)          == 68,  "HDAssetObj::name");
static_assert(offsetof(HDAssetObj, payload)       == 328, "HDAssetObj::payload");

#pragma pack(pop)

// -- Globals -------------------------------------------------------------------
static fs::path g_GameDir;
static fs::path g_ModsDir;

// -- Resolved Data Addresses ---------------------------------------------------
// Populated once in HooksInstall() by reading RIP-relative operands out of already pattern-scanned functions.
// Zero until resolved; Every access site below guards against that rather than dereferencing a null/garbage pointer.
static uintptr_t g_RingSlotArrayAddress   = 0;
static uintptr_t g_CacheArrAddress        = 0;
static uintptr_t g_CacheBListHeadAddress  = 0;
static uintptr_t g_HDFileCountAddress     = 0; // int32: bigfilehd.dat file count = number of CacheArr entries
static uintptr_t g_AsldListHeadAddress    = 0; // AsldRequest* (Head of the pending original pipeline requests)
static uintptr_t g_AsyncErrorAddress      = 0; // int32 (Set by AsldProcess when its fopen fails)
static uintptr_t g_BigfileAddress         = 0; // bigfile.x64.dat descriptor (Passed to the lookup)
static uintptr_t g_ArchiveFileAddress     = 0; // FILE* of bigfile.x64.dat
static uintptr_t g_HDParseAddress         = 0; // sub_1400F9E80; Identifies ring slots that belong to HD assets

// -- CRC-32/MPEG-2 -------------------------------------------------------------
static uint32_t LOK_CRC32(const std::string& input) {
    std::string s = input;
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c){ return (char)std::tolower(c); });
    uint32_t crc = 0xFFFFFFFF;
    for (unsigned char byte : s) {
        crc ^= (uint32_t)byte << 24;
        for (int bit = 0; bit < 8; ++bit) crc = (crc & 0x80000000) ? (crc << 1) ^ 0x04C11DB7 : (crc << 1);
    }
    return ~crc;
}

// -- Path Utilities ------------------------------------------------------------
static std::string NormalizePath(const std::string& path) {
    std::string s = path;
    std::replace(s.begin(), s.end(), '\\', '/');
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c){ return (char)std::tolower(c); });
    return s;
}

static std::string WideToUTF8(const std::wstring& w) {
    int len = WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, nullptr, 0, nullptr, nullptr);
    std::string s(len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, w.c_str(), -1, s.data(), len, nullptr, nullptr);
    if (!s.empty() && s.back() == '\0') s.pop_back();
    return s;
}

static fs::path FindModFile(const char* gameRelativePath) {
    if (!gameRelativePath || !*gameRelativePath) return {};
    const char* p = gameRelativePath;
    if (p[0] == '/' || p[0] == '\\') return {};
    if (p[0] != '\0' && p[1] == ':') return {};
    std::string normalized = NormalizePath(std::string(gameRelativePath));
    fs::path candidate = g_ModsDir / normalized;
    std::error_code ec;
    if (fs::is_regular_file(candidate, ec)) return candidate;
    return {};
}

static uint64_t ModFileSize(const fs::path& modPath) {
    std::error_code ec;
    uintmax_t size = fs::file_size(modPath, ec);
    return ec ? 0 : (uint64_t)size;
}

static void LogModLoad(const char* tag, const std::string& relKey, const fs::path& modPath) {
    uint32_t hash = LOK_CRC32(relKey);
    Log("[%s] %-45s | size: %7llu bytes | crc32: 0x%08X\n", tag, relKey.c_str(), (unsigned long long)ModFileSize(modPath), hash);
}

// -- Safe Memory Helpers -------------------------------------------------------
// ALL __try blocks must live in plain-C helper functions (MSVC C2712).

static bool TryGetAssetName(const HDAssetObj* obj, char* outBuf, size_t bufSize) {
    __try {
        if (!obj || !obj->name[0]) return false;
        strncpy_s(outBuf, bufSize, obj->name, _TRUNCATE);
        return true;
    } __except(EXCEPTION_EXECUTE_HANDLER) { return false; }
}

// Used where the object pointer's validity isn't already established by the engine handing it to us live (example: raw cache-array/linked-list scans in InvalidateModdedCacheEntries)
static int32_t TryReadAssetType(const HDAssetObj* obj) {
    __try { return obj->assetType; } __except(EXCEPTION_EXECUTE_HANDLER) { return -1; }
}

static int32_t TryReadSeqLoadId(const HDAssetObj* obj) {
    __try { return obj->seqLoadId; } __except(EXCEPTION_EXECUTE_HANDLER) { return 0; }
}

static int32_t TryReadAssetState(const HDAssetObj* obj) {
    __try { return obj->state; } __except(EXCEPTION_EXECUTE_HANDLER) { return -1; }
}

static __int64 TryReadOutputStructPtr(__int64 outputStruct) {
    __try { return *reinterpret_cast<__int64*>(outputStruct); } __except(EXCEPTION_EXECUTE_HANDLER) { return 0; }
}

static uint32_t TryReadOutputStructSeqId(__int64 outputStruct) {
    __try { return *reinterpret_cast<uint32_t*>(outputStruct + 8); } __except(EXCEPTION_EXECUTE_HANDLER) { return 0; }
}

// TrySwapRingSlotFile: Swaps the ring slot's FILE* to our mod file and reports what was there before.
// fileOffset is zeroed because loose files start at byte 0 (Not an archive offset obviously). fileSize gets the real size, 0 would also work (The worker measures the file when it's 0).
// origWasEngineOwned tells the caller whether the previous handle was a loose fopen() the engine would have closed (fcloseFlag=1); The shared archive handle (fcloseFlag=0) must never be closed.
static bool TrySwapRingSlotFile(RingSlot* slot, FILE* newFile, uint64_t actualFileSize, FILE** origFile, bool* origWasEngineOwned) {
    __try {
        *origFile           = slot->fileHandle;
        *origWasEngineOwned = slot->fcloseFlag != 0;
        slot->fileHandle    = newFile;
        slot->fileOffset    = 0;              // Loose File: Read from start
        slot->fileSize      = actualFileSize;
        slot->fcloseFlag    = 1;              // Engine cleanup calls its own fclose on our handle
        return true;
    } __except(EXCEPTION_EXECUTE_HANDLER) { return false; }
}

// Safely read the next pointer from a Cache B node (node+56).
static __int64* TryReadCacheBNext(const __int64* node) {
    __try { return reinterpret_cast<__int64*>(*reinterpret_cast<const __int64*>(reinterpret_cast<const char*>(node) + 56)); } __except(EXCEPTION_EXECUTE_HANDLER) { return nullptr; }
}

// Safely unlink a Cache B node by writing next ptr into prev's next field.
static void TryUnlinkCacheBNode(__int64* prev, __int64* next, uintptr_t nextOffset) {
    __try { *reinterpret_cast<__int64**>(reinterpret_cast<char*>(prev) + nextOffset) = next; } __except(EXCEPTION_EXECUTE_HANDLER) {}
}

// Finds the newest not-yet-started ASLD request matching what we just enqueued (Hook_AsldEnqueue). Returns null if nothing matches.
static AsldRequest* TryFindPendingAsldRequest(void* doneCb, void* ctx, int32_t memType, int64_t offset, int64_t size) {
    __try {
        AsldRequest* best = nullptr;
        for (AsldRequest* r = *reinterpret_cast<AsldRequest**>(g_AsldListHeadAddress); r; r = r->next) {
            if (r->doneCb != doneCb || r->ctx != ctx || r->memType != memType) continue;
            if (r->offset != offset || r->size != size || r->file != nullptr || r->state != 0 || r->cancelled) continue;
            if (!best || r->id > best->id) best = r;
        }
        return best;
    } __except(EXCEPTION_EXECUTE_HANDLER) { return nullptr; }
}

// True if node is still queued as the same request (Pool nodes get recycled, the id tells them apart).
static bool TryIsAsldRequestLive(const AsldRequest* node, int32_t id) {
    __try {
        for (const AsldRequest* r = *reinterpret_cast<AsldRequest**>(g_AsldListHeadAddress); r; r = r->next) { if (r == node) return r->id == id; }
        return false;
    } __except(EXCEPTION_EXECUTE_HANDLER) { return false; }
}

static bool TryReadAsldTuple(const AsldRequest* node, FILE** file, int64_t* offset, int64_t* size) {
    __try {
        *file   = node->file;
        *offset = node->offset;
        *size   = node->size;
        return true;
    } __except(EXCEPTION_EXECUTE_HANDLER) { return false; }
}

// -- Game fopen/fclose ---------------------------------------------------------
// g_GameFopen is resolved via byte-pattern scan in HooksInstall() (the "fopen" CRT stub jumping into common_fsopen).
// g_GameFclose is read from the "call fclose" inside AsldProcess (See DataOffsets::GameFcloseCallOffset), Falling back to Patterns::GameFcloseRVA.
typedef FILE*(__cdecl* PFN_GameFopen) (const char* path, const char* mode);
typedef int  (__cdecl* PFN_GameFclose)(FILE* stream);
static  PFN_GameFopen  g_GameFopen  = nullptr;
static  PFN_GameFclose g_GameFclose = nullptr;

// GameFclose: Only call this for FILE* handles that aren't tracked by the engine's cleanup (example: fcloseFlag=0 handles, or an engine-owned handle we just replaced).
// With fcloseFlag=1 the engine calls its fclose automatically; Calling this separately would double-close and corrupt the heap.
static void GameFclose(FILE* fp) { if (fp && g_GameFclose) g_GameFclose(fp); }

// -- Engine helpers (Resolved like the data addresses above) -------------------
typedef const BigfileEntry* (__fastcall* PFN_BigfileLookup)(void* bigfile, const char* name);                        // sub_140002890
typedef void*               (__fastcall* PFN_EngineAlloc)(uint64_t size, uint8_t memType, void* unused, int heap);  // sub_14008EE00
typedef char                (__fastcall* PFN_AsldProcess)(__int64 a1, __int64 a2, __int64 a3);                     // sub_140184730 (Arguments unused)
static PFN_BigfileLookup g_BigfileLookup = nullptr;
static PFN_EngineAlloc   g_EngineAlloc   = nullptr;
static PFN_AsldProcess   g_AsldProcess   = nullptr;

static const BigfileEntry* LookupArchiveEntry(const char* name) {
    if (!g_BigfileLookup || !g_BigfileAddress) return nullptr;
    return g_BigfileLookup(reinterpret_cast<void*>(g_BigfileAddress), name);
}

static FILE* ArchiveFile() { return g_ArchiveFileAddress ? *reinterpret_cast<FILE**>(g_ArchiveFileAddress) : nullptr; }

// -- HD Redirect Registry ------------------------------------------------------
// Which HD asset objects currently hold data that came from a mod. Keyed by object pointer, valued by the seqLoadId it was redirected for (Objects are pooled and reused, A new load gets a new seqLoadId).
static CRITICAL_SECTION g_HDLock;
static std::unordered_map<const HDAssetObj*, int32_t> g_HDRedirects;

static void MarkHDRedirected(const HDAssetObj* obj, int32_t seqLoadId) {
    EnterCriticalSection(&g_HDLock);
    g_HDRedirects[obj] = seqLoadId;
    LeaveCriticalSection(&g_HDLock);
}

static bool IsHDRedirected(const HDAssetObj* obj) {
    int32_t seq = TryReadSeqLoadId(obj);
    if (seq == 0) return false;
    EnterCriticalSection(&g_HDLock);
    auto it = g_HDRedirects.find(obj);
    bool redirected = (it != g_HDRedirects.end() && it->second == seq);
    LeaveCriticalSection(&g_HDLock);
    return redirected;
}

// -- ASLD Redirect Registry ------------------------------------------------------
// Original pipeline requests we re-issued against a mod file. The engine cancels requests by the tuple it originally passed (archive FILE*, archive offset, archive size, ...)
// So we remember that tuple and the node we created in its place; Hook_AsldCancel translates it.
struct AsldRedirect {
    int64_t      origOffset;
    int64_t      origSize;
    void*        doneCb;
    void*        ctx;
    int32_t      memType;
    AsldRequest* node;
    int32_t      nodeId;
};

static CRITICAL_SECTION          g_AsldLock;
static std::vector<AsldRedirect> g_AsldRedirects;

// Drops entries whose request has finished (Node returned to the pool or recycled). Caller holds g_AsldLock.
static void PruneAsldRedirects() {
    g_AsldRedirects.erase(std::remove_if(g_AsldRedirects.begin(), g_AsldRedirects.end(), [](const AsldRedirect& r) { return !TryIsAsldRequestLive(r.node, r.nodeId); }), g_AsldRedirects.end());
}

// -- Cache A Invalidation ------------------------------------------------------
// Clears Cache A entries for modded assets so that the next HDResolve call does a fresh lookup that goes all the way through to the ring buffer.
// Without this, Skin changes and level reloads return the cached asset object and skip Hook_RingEnqueue entirely; Mods stop applying after first load.
static void InvalidateModdedCacheEntries() {
    // Strategy: Only invalidate cache entries for modded assets that were NOT loaded from the mod (Loaded from the archive, e.g. before the hooks were installed).
    // Assets we redirected ourselves (g_HDRedirects) are correct already so we leave them alone, This prevents the skin change menu from repeatedly clearing correctly-loaded mod assets.

    // Addresses failed to resolve at startup; HooksInstall() already logged this. Skip silently rather than dereferencing a null or garbage pointer on every skin change / level load.
    if (!g_CacheArrAddress || !g_CacheBListHeadAddress || !g_HDFileCountAddress) { return; }

    // CacheArr has one slot per bigfilehd.dat entry (Indexed by HDAssetObj::hashIndex), So that's the bound.
    // Previous builds used the engine's allocated-asset-object counter here, Which is usually far smaller, So modded assets with a
    // higher archive index kept their stale cache entry across skin changes and level reloads.
    int       fileCount = *reinterpret_cast<int*>(g_HDFileCountAddress);
    uint64_t* cacheArr  = *reinterpret_cast<uint64_t**>(g_CacheArrAddress);
    int cleared         = 0;
    int kept            = 0;

    // -- Cache A ---------------------------------------------------------------
    if (cacheArr && fileCount > 0 && fileCount <= 100000) {
        for (int i = 0; i < fileCount; i++) {
            __int64 obj = (__int64)cacheArr[i];
            if (!obj || obj < 0x10000 || obj > 0x7FFFFFFFFFFF) continue;

            auto* assetObj = reinterpret_cast<HDAssetObj*>(obj);

            int32_t assetType = TryReadAssetType(assetObj);
            if (assetType < HD_DDS || assetType > HD_TRACK) continue; // -1 (Unreadable) is skipped along with it

            char name[sizeof(HDAssetObj::name)] = {};
            if (!TryGetAssetName(assetObj, name, sizeof(name))) continue;
            if (FindModFile(name).empty()) continue;

            if (IsHDRedirected(assetObj)) { kept++; } // Already loaded from mod; Leave the cache intact.
            else { // Loaded from archive; Clear so next resolve goes through ring buffer and gets our modded file.
                cacheArr[i] = 0;
                cleared++;
            }
        }
    }
    // -- Cache B ---------------------------------------------------------------
    auto** listHead = reinterpret_cast<__int64**>(g_CacheBListHeadAddress); {
        __int64* prev = nullptr;
        __int64* curr = *listHead;
        while (curr) {
            __int64* next = TryReadCacheBNext(curr);
            if (!next && curr != *listHead) break;

            char name[sizeof(HDAssetObj::name)] = {};
            auto* assetObj = reinterpret_cast<HDAssetObj*>(curr);

            int32_t assetType = TryReadAssetType(assetObj);
            bool typeSupported = (assetType >= HD_DDS && assetType <= HD_TRACK);

            if (typeSupported
                && TryGetAssetName(assetObj, name, sizeof(name))
                && !FindModFile(name).empty()) {
                if (!IsHDRedirected(assetObj)) { // Loaded from archive; Unlink from Cache B
                    if (prev) TryUnlinkCacheBNode(prev, next, 56);
                    else *listHead = next;
                    if (cacheArr && fileCount > 0) {
                        int hashIdx = assetObj->hashIndex;
                        if (hashIdx >= 0 && hashIdx < fileCount) cacheArr[hashIdx] = 0;
                    }
                    cleared++;
                    curr = next;
                    continue;
                } else { kept++; }
            }
            prev = curr;
            curr = next;
        }
    }
    if ((cleared > 0 || kept > 0) && g_Config.verboseLogging) Log("[MOD] Cache: Cleared %d stale and kept %d valid mod entries\n", cleared, kept);
}

// -- Trampoline typedefs -------------------------------------------------------
typedef __int64(__fastcall* PFN_AsldEnqueue)(FILE* file, __int64 offset, __int64 size, void* doneCb, void* ctx, int priority, int memType, __int64 unused, const char* name, void* streamCb, void* streamCtx, void* cancelCb);
typedef void   (__fastcall* PFN_AsldCancel)(FILE* file, __int64 offset, __int64 size, void* doneCb, void* ctx, int memType);
typedef char   (__fastcall* PFN_SyncRead)(const char* name, void* dest, __int64 size, __int64 offset);
typedef void*  (__fastcall* PFN_LoadFileSync)(const char* name, uint8_t memType);
typedef __int64(__fastcall* PFN_HDResolve)(__int64 outputStruct, char* baseName, int assetType);
typedef __int64(__fastcall* PFN_HDFinalize)(__int64 fileBuffer, __int64 fileSize, HDAssetObj* assetObj);
typedef __int64(__fastcall* PFN_RingEnqueue)(__int64 a1);
typedef FILE*  (__cdecl*    PFN_FsOpen)(const char* FileName, const char* Mode, int ShFlag);
typedef __int64(__fastcall* PFN_SkinChange)(__int64 a1, __int64 a2);                 // Skin Change / Hot Reload. Zeros scene graph and calls char loader.
typedef __int64(__fastcall* PFN_CharInit)(__int64 a1, __int64 a2, __int64 a3);       // Character Initialization. Called on first load and level reload.
typedef HANDLE(WINAPI* PFN_CreateFileW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);
typedef HANDLE(WINAPI* PFN_CreateFileA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE);

static PFN_AsldEnqueue  g_OrigAsldEnqueue  = nullptr;
static PFN_AsldCancel   g_OrigAsldCancel   = nullptr;
static PFN_SyncRead     g_OrigSyncRead     = nullptr;
static PFN_LoadFileSync g_OrigLoadFileSync = nullptr;
static PFN_HDResolve    g_OrigHDResolve    = nullptr;
static PFN_HDFinalize   g_OrigHDFinalize   = nullptr;
static PFN_RingEnqueue  g_OrigRingEnqueue  = nullptr;
static PFN_FsOpen       g_OrigFsOpen       = nullptr;
static PFN_SkinChange   g_OrigSkinChange   = nullptr;
static PFN_CharInit     g_OrigCharInit     = nullptr;
static PFN_CreateFileW  g_OrigCreateFileW  = nullptr;
static PFN_CreateFileA  g_OrigCreateFileA  = nullptr;

// -- Hook: CreateFileW/A (diagnostic) -----------------------------------------
static HANDLE WINAPI Hook_CreateFileW(LPCWSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode, LPSECURITY_ATTRIBUTES lpSecurity, DWORD dwCreation, DWORD dwFlags, HANDLE hTemplate) {
    if (lpFileName && g_Config.verboseLogging) {
        std::string narrow = WideToUTF8(std::wstring(lpFileName));
        if (NormalizePath(narrow).find("legacy of kain") != std::string::npos) Log("[CREATEFILE-W] \"%s\"\n", narrow.c_str());
    }
    return g_OrigCreateFileW(lpFileName, dwDesiredAccess, dwShareMode, lpSecurity, dwCreation, dwFlags, hTemplate);
}

static HANDLE WINAPI Hook_CreateFileA(
    LPCSTR lpFileName, DWORD dwDesiredAccess, DWORD dwShareMode,
    LPSECURITY_ATTRIBUTES lpSecurity, DWORD dwCreation,
    DWORD dwFlags, HANDLE hTemplate) {
    if (lpFileName && g_Config.verboseLogging) { if (NormalizePath(std::string(lpFileName)).find("legacy of kain") != std::string::npos) Log("[CREATEFILE-A] \"%s\"\n", lpFileName); }
    return g_OrigCreateFileA(lpFileName, dwDesiredAccess, dwShareMode, lpSecurity, dwCreation, dwFlags, hTemplate);
}

// -- Hook: sub_140184480 (Original Pipeline ASLD Enqueue) ----------------------
// Every asynchronous original-pipeline read goes through here (LoadEnqueue for .x64.DRM/.x64.VRM etc., plus a few streaming readers).
// For reads from bigfile.x64.dat whose name has a modded counterpart we re-issue the request as a loose read:
//   file = null       -> AsldProcess fopen()s the request's own filename (Copied from "name"), Hook_FsOpen redirects that into mods/, And the engine fcloses it when done.
//   offset            -> Made relative to the start of the file (Archive offset - entry offset), So partial/streamed reads keep working.
//   size              -> The mod's size for whole-file reads; Partial reads keep their size and must fit inside the mod file.
// Destination buffers are allocated by AsldProcess from the request's size, And .x64.VRM uses a streaming parser, So a mod that's a different size than the original is fine here.
static __int64 __fastcall Hook_AsldEnqueue(FILE* file, __int64 offset, __int64 size, void* doneCb, void* ctx, int priority, int memType, __int64 unused, const char* name, void* streamCb, void* streamCtx, void* cancelCb) {
    if (!g_HooksReady || !name || !*name || !file || file != ArchiveFile()) return g_OrigAsldEnqueue(file, offset, size, doneCb, ctx, priority, memType, unused, name, streamCb, streamCtx, cancelCb);

    fs::path modFile = FindModFile(name);
    if (modFile.empty()) {
        if (g_Config.verboseLogging && g_Config.logAllFiles) Log("[TRACE] AsldEnqueue: \"%s\" | offset: %lld | size: %lld\n", name, (long long)offset, (long long)size);
        return g_OrigAsldEnqueue(file, offset, size, doneCb, ctx, priority, memType, unused, name, streamCb, streamCtx, cancelCb);
    }

    const BigfileEntry* entry = LookupArchiveEntry(name);
    uint64_t modSize = ModFileSize(modFile);
    if (!entry || modSize == 0) {
        Log("[MOD] ORIG: \"%s\" has a mod but %s; Loading the original instead\n", name, entry ? "the mod file is empty/unreadable" : "it isn't in bigfile.x64.dat");
        return g_OrigAsldEnqueue(file, offset, size, doneCb, ctx, priority, memType, unused, name, streamCb, streamCtx, cancelCb);
    }

    const int64_t relOffset = offset - (int64_t)entry->offset;
    const bool    wholeFile = (relOffset == 0 && (uint64_t)size == entry->size);
    const int64_t newSize   = wholeFile ? (int64_t)modSize : size;
    if (relOffset < 0 || newSize <= 0 || (uint64_t)(relOffset + newSize) > modSize) {
        Log("[MOD] ORIG: Partial read of \"%s\" (offset %lld, size %lld) falls outside the mod file (%llu bytes); Loading the original instead\n", name, (long long)relOffset, (long long)size, (unsigned long long)modSize);
        return g_OrigAsldEnqueue(file, offset, size, doneCb, ctx, priority, memType, unused, name, streamCb, streamCtx, cancelCb);
    }

    __int64 result = g_OrigAsldEnqueue(nullptr, relOffset, newSize, doneCb, ctx, priority, memType, unused, name, streamCb, streamCtx, cancelCb);

    // Remember the request so a later cancellation by its original tuple can find it.
    EnterCriticalSection(&g_AsldLock);
    PruneAsldRedirects();
    if (AsldRequest* node = TryFindPendingAsldRequest(doneCb, ctx, memType, relOffset, newSize)) g_AsldRedirects.push_back({ offset, size, doneCb, ctx, memType, node, node->id });
    else Log("[MOD] ORIG: Couldn't locate the redirected request for \"%s\"; Cancelling it won't work\n", name);
    LeaveCriticalSection(&g_AsldLock);

    if (wholeFile) LogModLoad("MOD ORIG", NormalizePath(std::string(name)), modFile);
    if (g_Config.verboseLogging) Log("[MOD] ORIG Redirected: \"%s\" -> \"%s\" | offset: %lld | size: %lld (Archive: %llu)\n", name, modFile.string().c_str(), (long long)relOffset, (long long)newSize, (unsigned long long)entry->size);
    return result;
}

// -- Hook: sub_140184DA0 (Original Pipeline ASLD Cancel) -----------------------
// The engine cancels with the tuple it originally enqueued (Archive FILE*, archive offset, archive size, ...). For requests we redirected that tuple no longer exists,
// So after the normal cancel we look up the redirect and cancel the request we actually created with its current (FILE*, offset, size).
static void __fastcall Hook_AsldCancel(FILE* file, __int64 offset, __int64 size, void* doneCb, void* ctx, int memType) {
    g_OrigAsldCancel(file, offset, size, doneCb, ctx, memType);
    if (!g_HooksReady || !file || file != ArchiveFile()) return;

    EnterCriticalSection(&g_AsldLock);
    for (auto it = g_AsldRedirects.begin(); it != g_AsldRedirects.end();) {
        if (it->origOffset != offset || it->origSize != size || it->doneCb != doneCb || it->ctx != ctx || it->memType != memType) { ++it; continue; }

        FILE*   nodeFile   = nullptr;
        int64_t nodeOffset = 0, nodeSize = 0;
        if (TryIsAsldRequestLive(it->node, it->nodeId) && TryReadAsldTuple(it->node, &nodeFile, &nodeOffset, &nodeSize)) {
            g_OrigAsldCancel(nodeFile, nodeOffset, nodeSize, doneCb, ctx, memType);
            if (g_Config.verboseLogging) Log("[MOD] ORIG Cancelled redirected request #%d\n", it->nodeId);
        }
        it = g_AsldRedirects.erase(it);
    }
    LeaveCriticalSection(&g_AsldLock);
}

// -- Synchronous Original Pipeline Reads -----------------------------------------
// Reads [offset, offset + size) of a mod file into dest via Win32 (No FILE* crosses the CRT boundary). Bytes past the end of the mod file are zero-filled.
static bool ReadModFile(const fs::path& modPath, uint64_t offset, void* dest, uint64_t size, uint64_t* bytesRead) {
    *bytesRead = 0;
    HANDLE h = CreateFileW(modPath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (h == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER pos; pos.QuadPart = (LONGLONG)offset;
    bool ok = SetFilePointerEx(h, pos, nullptr, FILE_BEGIN) != FALSE;
    auto* out = static_cast<uint8_t*>(dest);
    while (ok && *bytesRead < size) {
        DWORD chunk = (DWORD)std::min<uint64_t>(size - *bytesRead, 1u << 30);
        DWORD got   = 0;
        if (!ReadFile(h, out + *bytesRead, chunk, &got, nullptr)) { ok = false; break; }
        if (got == 0) break; // EOF
        *bytesRead += got;
    }
    CloseHandle(h);
    if (ok && *bytesRead < size) memset(out + *bytesRead, 0, (size_t)(size - *bytesRead));
    return ok;
}

// The engine's synchronous read pumps AsldProcess until the whole async queue is empty before returning; Keep that behaviour so callers relying on it don't notice we skipped the archive.
// Stops early if AsldProcess flags an async error (A failed fopen); The next tick raises the engine's own "Async load error." for it.
static void DrainAsyncQueue() {
    if (!g_AsldProcess || !g_AsldListHeadAddress || !g_AsyncErrorAddress) return;
    while (*reinterpret_cast<void**>(g_AsldListHeadAddress) && !*reinterpret_cast<int32_t*>(g_AsyncErrorAddress)) g_AsldProcess(0, 0, 0);
}

// -- Hook: sub_140085870 (Original Pipeline Synchronous Read) -------------------
// (name, dest, size, offset): Reads size bytes (Whole file when size <= 0) starting offset bytes into the file. The caller owns dest, So for whole-file reads we can't exceed the
// archive entry's size (That's what callers allocate for); Larger mods are truncated here with a warning. LoadFileSync (below) is the common caller and isn't limited by this.
static char __fastcall Hook_SyncRead(const char* name, void* dest, __int64 size, __int64 offset) {
    if (!g_HooksReady || !name || !*name || !dest) return g_OrigSyncRead(name, dest, size, offset);

    fs::path modFile = FindModFile(name);
    if (modFile.empty()) {
        if (g_Config.verboseLogging && g_Config.logAllFiles) Log("[TRACE] SyncRead: \"%s\"\n", name);
        return g_OrigSyncRead(name, dest, size, offset);
    }

    const BigfileEntry* entry = LookupArchiveEntry(name);
    uint64_t modSize = ModFileSize(modFile);
    if (!entry || modSize == 0) return g_OrigSyncRead(name, dest, size, offset);

    uint64_t readSize = (uint64_t)size;
    if (size <= 0) {
        readSize = std::min<uint64_t>(modSize, entry->size);
        if (modSize > entry->size) Log("[MOD] SYNC: \"%s\" is larger than the original (%llu > %llu bytes) and this loader can't grow its buffer; Truncated!\n", name, (unsigned long long)modSize, (unsigned long long)entry->size);
    }
    else if (offset == 0 && (uint64_t)size == entry->size && modSize != entry->size) {
        Log("[MOD] SYNC: \"%s\" is %llu bytes but this loader reads exactly the original's %llu bytes; Keep this file the same size as the original!\n", name, (unsigned long long)modSize, (unsigned long long)entry->size);
    }

    uint64_t got = 0;
    if (!ReadModFile(modFile, (uint64_t)std::max<__int64>(offset, 0), dest, readSize, &got)) {
        Log("[MOD] SYNC: Failed to read \"%s\"; Loading the original instead\n", modFile.string().c_str());
        return g_OrigSyncRead(name, dest, size, offset);
    }
    if (got < readSize) Log("[MOD] SYNC: \"%s\" ended early (%llu of %llu bytes), Zero-filled the rest\n", name, (unsigned long long)got, (unsigned long long)readSize);

    if (offset == 0) LogModLoad("MOD SYNC", NormalizePath(std::string(name)), modFile);
    DrainAsyncQueue();
    return 1;
}

// -- Hook: sub_1400859E0 (Original Pipeline LoadFileSync) -----------------------
// (name, memType) -> Buffer: The engine allocates round_up(archiveSize, 2048) bytes and reads the whole file into it. We allocate from the mod's size with the engine's own allocator
// (Same heap/memType, So the engine frees it normally) and fill it from the mod file.
static void* __fastcall Hook_LoadFileSync(const char* name, uint8_t memType) {
    if (!g_HooksReady || !name || !*name || !g_EngineAlloc) return g_OrigLoadFileSync(name, memType);

    fs::path modFile = FindModFile(name);
    if (modFile.empty()) return g_OrigLoadFileSync(name, memType);

    uint64_t modSize = ModFileSize(modFile);
    if (modSize == 0) return g_OrigLoadFileSync(name, memType);

    void* buffer = g_EngineAlloc((modSize + 2047) & ~2047ull, memType, nullptr, 0);
    if (!buffer) {
        Log("[MOD] SYNC: Engine allocation of %llu bytes failed for \"%s\"; Loading the original instead\n", (unsigned long long)modSize, name);
        return g_OrigLoadFileSync(name, memType);
    }

    uint64_t got = 0;
    if (!ReadModFile(modFile, 0, buffer, modSize, &got)) {
        // The block stays allocated (It's the engine's heap and there's no safe way to hand it back from here); Only happens if the file vanished mid-load.
        Log("[MOD] SYNC: Failed to read \"%s\"; Loading the original instead\n", modFile.string().c_str());
        return g_OrigLoadFileSync(name, memType);
    }

    LogModLoad("MOD SYNC", NormalizePath(std::string(name)), modFile);
    DrainAsyncQueue();
    return buffer;
}

// -- Hook: sub_1400F29C0 (HD ring buffer enqueuer) -----------------------------
static __int64 __fastcall Hook_RingEnqueue(__int64 a1) {
    __int64 result = g_OrigRingEnqueue(a1);

    if (!g_RingSlotArrayAddress || !g_HDParseAddress) return result; // Address failed to resolve at startup

    uint32_t  slotIdx = ((uint32_t)result - 1) & 0x3FF;
    auto*     slot    = reinterpret_cast<RingSlot*>(g_RingSlotArrayAddress + sizeof(RingSlot) * slotIdx);

    // Two other engine systems share this ring with HDResolve and put something else at +80, Only HD asset slots use HDParse as their worker callback.
    if (slot->parseCb != reinterpret_cast<void*>(g_HDParseAddress)) return result;

    auto* assetObj = reinterpret_cast<HDAssetObj*>(slot->assetObjPtr);
    if (!assetObj) return result;

    // DDS (0) | SRM (1) | LIGHT (2) | TRACK (3) - Everything HDResolve can produce.
    if (assetObj->assetType < HD_DDS || assetObj->assetType > HD_TRACK) return result;

    char assetName[sizeof(HDAssetObj::name)] = {};
    if (!TryGetAssetName(assetObj, assetName, sizeof(assetName))) return result;

    fs::path modFile = FindModFile(assetName);
    if (modFile.empty()) {
        if (g_Config.verboseLogging && g_Config.logAllFiles) Log("[TRACE HD ENQUEUE] \"%s\"\n", assetName);
        return result;
    }

    if (!g_GameFopen) {
        Log("[MOD] g_GameFopen not set; Cannot redirect \"%s\"\n", assetName);
        return result;
    }

    std::string modPathStr = modFile.string();
    LogModLoad("MOD HD", NormalizePath(std::string(assetName)), modFile);

    uint64_t actualSize = ModFileSize(modFile);
    if (actualSize == 0) {
        Log("[MOD] Cannot determine file size for: \"%s\"\n", modPathStr.c_str());
        return result;
    }

    FILE* modFp = g_GameFopen(modPathStr.c_str(), "rb");
    if (!modFp) {
        Log("[MOD] Failed to open: \"%s\"\n", modPathStr.c_str());
        return result;
    }

    FILE* origFp = nullptr;
    bool  origWasEngineOwned = false;
    if (!TrySwapRingSlotFile(slot, modFp, actualSize, &origFp, &origWasEngineOwned)) { // Swap failed; Engine never received this handle so we close it. Use GameFclose to match the CRT that opened it (g_GameFopen).
        GameFclose(modFp);
        Log("[MOD] Slot swap failed for: \"%s\"\n", assetName);
        return result;
    }

    // Loose (Non-archive) assets arrive with a handle HDResolve fopen()ed itself and flagged for closing; We just took that slot over so the engine will never close it, We do.
    // The archive handle (fcloseFlag=0) is shared by every HD read and must stay open.
    if (origWasEngineOwned && origFp && origFp != modFp) GameFclose(origFp);

    // The worker hasn't been signalled for this slot yet (Dispatch happens on the next tick), So there's no race with the swap above.
    MarkHDRedirected(assetObj, assetObj->seqLoadId);
    Log("[MOD] HD Slot %u | Swapped: \"%s\" -> \"%s\"\n", slotIdx, assetName, modPathStr.c_str());
    return result;
}

// -- Hook: common_fsopen<char> (Address resolved via pattern scan) -----------
// Intercepts all internal fopen calls.
// For the original pipeline: Fires when AsldProcess opens a request Hook_AsldEnqueue redirected (file == null -> fopen(request->fileName)).
// Also catches any other relative fopen the engine does (e.g. HDResolve's loose-file fallback) so new loose files can be dropped into mods/ too.
// We redirect the path to our mod file. Engine manages the FILE* lifecycle. All paths through here log when verbose so we can diagnose redirects.
// NOTE: common_fsopen takes 3 arguments (name, mode, share flag); The share flag must be forwarded or the CRT receives whatever was left in r8.
static thread_local char t_FsOpenRedirect[MAX_PATH * 2];

static FILE* __cdecl Hook_FsOpen(const char* FileName, const char* Mode, int ShFlag) {
    if (!g_HooksReady) return g_OrigFsOpen(FileName, Mode, ShFlag);
    if (!FileName || !*FileName) return g_OrigFsOpen(FileName, Mode, ShFlag);

    // Diagnostic: Log every fopen call. Gated behind FopenTrace=1 in INI because it fires for every save file, config file, etc. (Very noisy.)
    if (g_Config.fopenTrace) Log("[FOPEN TRACE] \"%s\"\n", FileName);

    fs::path modFile = FindModFile(FileName);
    if (modFile.empty()) return g_OrigFsOpen(FileName, Mode, ShFlag);

    std::string modPathStr = modFile.string();
    if (modPathStr.size() >= sizeof(t_FsOpenRedirect) - 1) {
        Log("[MOD] FsOpen path too long (%zu): \"%s\"\n", modPathStr.size(), modPathStr.c_str());
        return g_OrigFsOpen(FileName, Mode, ShFlag);
    }

    memcpy(t_FsOpenRedirect, modPathStr.c_str(), modPathStr.size() + 1);
    LogModLoad("MOD FOPEN", NormalizePath(std::string(FileName)), modFile);
    if (g_Config.verboseLogging) Log("[MOD] FsOpen: \"%s\" -> \"%s\"\n", FileName, t_FsOpenRedirect);
    return g_OrigFsOpen(t_FsOpenRedirect, Mode, ShFlag);
}

// -- Hook: sub_1400FA530 (HD Asset Resolver) -----------------------------------
// Pure passthrough and diagnostics only, No cache clearing.
static __int64 __fastcall Hook_HDResolve(
    __int64 outputStruct, char* baseName, int assetType) {
    __int64 result = g_OrigHDResolve(outputStruct, baseName, assetType);

    if (!g_Config.verboseLogging || !baseName || !*baseName) return result;

    // The engine appends these itself before looking the asset up (HDResolve's switch on assetType).
    static const char* extensions[] = { ".dds", ".srm", ".light", ".track" };
    const char* ext = (assetType >= HD_DDS && assetType <= HD_TRACK) ? extensions[assetType] : nullptr;
    if (!ext) {
        if (g_Config.logAllFiles) Log("[TRACE HD] HDResolve: \"%s\" | Unhandled assetType: %d\n", baseName, assetType);
        return result;
    }

    std::string fullRelKey = NormalizePath(std::string(baseName)) + ext;

    if (!FindModFile(fullRelKey.c_str()).empty()) {
        __int64  assetPtr = TryReadOutputStructPtr(outputStruct);
        uint32_t seqId    = TryReadOutputStructSeqId(outputStruct);
        Log("[MOD] HDResolve hit: \"%s\" | Asset Pointer: 0x%llX | seqID: %u | From mod: %s\n",
            fullRelKey.c_str(), (unsigned long long)assetPtr, seqId, (assetPtr && IsHDRedirected(reinterpret_cast<HDAssetObj*>(assetPtr))) ? "yes" : "no (cached from archive)");
    }
    else if (g_Config.logAllFiles) { Log("[TRACE HD] HDResolve: \"%s\" | Type: %d\n", baseName, assetType); }
    return result;
}

// -- Hook: sub_1400FA0B0 (HD Finalize, Main Thread) ----------------------------
// Called on the tick after the worker finished HDParse, For every HD asset type (Previously named "ModelProcessor"; It isn't SRM-specific).
// Diagnostics only: Reports whether the engine accepted a modded file. A rejected file (state 3) means the engine's parser didn't like it (Bad DDS FourCC, Wrong SRM magic, etc.)
static __int64 __fastcall Hook_HDFinalize(__int64 fileBuffer, __int64 fileSize, HDAssetObj* assetObj) {
    __int64 result = g_OrigHDFinalize(fileBuffer, fileSize, assetObj);
    if (!assetObj) return result;

    bool redirected = IsHDRedirected(assetObj);
    if (!redirected && !(g_Config.verboseLogging && g_Config.logAllFiles)) return result;

    char name[sizeof(HDAssetObj::name)] = {};
    TryGetAssetName(assetObj, name, sizeof(name));
    int32_t state = TryReadAssetState(assetObj);

    if (!redirected) Log("[PROCESSOR] \"%s\" | State: %d\n", name, state);
    else if (state == HD_READY) Log("[MOD] HD Ready: \"%s\" (%lld bytes)\n", name, (long long)fileSize);
    else Log("[MOD] HD REJECTED by the engine: \"%s\" | State: %d (Check that the modded file is valid for its format)\n", name, state);
    return result;
}

// -- Hook: sub_1401726B0 (Skin Change / Hot Reload) ----------------------------
// Called when the player switches character skins.
// Invalidates Cache A entries for modded assets so the subsequent HDResolve does a fresh ring buffer load instead of returning the cached object and bypassing Hook_RingEnqueue.
static __int64 __fastcall Hook_SkinChange(__int64 a1, __int64 a2) {
    InvalidateModdedCacheEntries();
    return g_OrigSkinChange(a1, a2);
}

// -- Hook: sub_140172240 (Character Initialization) ----------------------------
// Called on first character load and on level reload. Same cache invalidation required; Without it the mods stop applying after the initial load.
static __int64 __fastcall Hook_CharInit(__int64 a1, __int64 a2, __int64 a3) {
    InvalidateModdedCacheEntries();
    return g_OrigCharInit(a1, a2, a3);
}

// -- Byte Pattern Signatures ---------------------------------------------------
// Every hooked function above is located at runtime by scanning .text for one of these signatures (PatternScanner.h) rather than a hardcoded RVA.
// So a game update that merely relocates code doesn't break the loader. (Bytes that vary across builds (RIP relative call/lea/mov operands) are wildcarded with "??")
// All patterns below were verified unique within .text on game version 1.0.7 via IDA.
namespace Patterns {
    // Original pipeline
    constexpr const char* AsldEnqueue  = "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 48 89 7C 24 20 41 56 48 8B 05 ?? ?? ?? ?? 4D 8B D9 8B 6C 24 40 49 8B D8 4C 8B 74 24 30 48 8B FA 48 8B F1";
    constexpr const char* AsldCancel   = "40 57 4C 8B 15 ?? ?? ?? ?? 48 8B F9 4D 85 D2 0F 84 ?? ?? ?? ?? 44 8B 5C 24 38 48 89 5C 24 10 48 8B 5C 24 30";
    constexpr const char* AsldProcess  = "48 89 5C 24 20 55 41 54 41 55 41 56 41 57 48 83 EC 30 48 8B 1D ?? ?? ?? ?? 4C 8D 25 ?? ?? ?? ?? 48 89 74 24 68"; // Not hooked; Called to drain the queue
    constexpr const char* SyncRead     = "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 18 57 48 83 EC 20 48 8B EA 48 8B D9 48 8B D1 49 8B F1 48 8D 0D ?? ?? ?? ?? 49 8B F8 E8 ?? ?? ?? ?? 48 85 FF 7F 03";
    constexpr const char* LoadFileSync = "48 89 5C 24 08 48 89 6C 24 10 48 89 74 24 20 57 48 83 EC 30 0F B6 EA 48 8B F1 48 8B D1 48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 45 33 C9 40 0F B6 D5 48 8B 38 48 81 C7 FF 07 00 00";
    constexpr const char* FsOpen       = "48 89 5C 24 10 48 89 74 24 18 57 48 83 EC 30 41 8B F0 48 8B DA 48 8B F9 48 85 C9 75 22";

    // Remaster pipeline
    constexpr const char* HDResolve    = "44 89 44 24 18 55 53 57 41 54 48 8D AC 24 68 FF FF FF 48 81 EC 98 01 00 00 48 8B F9 48 8D 4C 24 70 48 2B CA";
    constexpr const char* HDFinalize   = "48 89 5C 24 08 4C 89 44 24 18 55 56 57 41 54 41 55 41 56 41 57 48 83 EC 60 41 8B 00 33 DB 49 8B F0 48 8B E9 41 BD 03 00 00 00";
    constexpr const char* HDParse      = "48 89 6C 24 10 48 89 74 24 18 48 89 7C 24 20 41 56 48 83 EC 50 41 8B 00 49 8B F8 48 8B EA 48 8B F1 85 C0"; // Not hooked; Identifies HD ring slots
    constexpr const char* RingEnqueue  = "48 89 5C 24 08 48 89 74 24 10 57 48 83 EC 20 8B 35 ?? ?? ?? ?? 48 8B D9 8B C6 33 D2 25 FF 03 00 00 41 B8 B0 00 00 00 48 69 F8 B0 00 00 00";
    constexpr const char* SkinChange   = "48 83 EC 28 48 89 7C 24 20 48 8B F9 E8 ?? ?? ?? ?? 85 C0 74 4D 48 8D 15 ?? ?? ?? ?? 41 B8 B2 00 00 00";
    constexpr const char* CharInit     = "40 55 56 57 48 81 EC 70 02 00 00 49 8B E8 48 8B F2 48 8B F9 E8 ?? ?? ?? ?? 48 85 FF 75 13";

    // fopen; Tiny CRT stub that sets the "text mode" flag and tail-jumps into common_fsopen (FsOpen above).
    // Short but the immediate (0x40) followed by an unconditional jmp is an uncommon enough combo to scan for reliably.
    constexpr const char* GameFopen = "41 B8 40 00 00 00 E9 ?? ?? ?? ??";

    // fclose; Statically-linked CRT function whose prologue is byte-identical to several sibling file functions (ftell, ftelli64, etc.) so it can't be scanned for directly.
    // It's read from AsldProcess' "call fclose" instead (DataOffsets::GameFcloseCallOffset) and checked against this prologue; The RVA is the 1.0.7 fallback.
    constexpr const char*  GameFclosePrologue = "48 89 5C 24 08 48 89 7C 24 10 55 48 8B EC 48 83 EC 60";
    constexpr uintptr_t    GameFcloseRVA      = 0x46FEA8;
}

// -- Data Address Offsets ------------------------------------------------------
// These globals/helpers are read as a RIP-relative operand at a fixed byte offset *inside* a function already located above via pattern scan.
// This only holds as long as the compiler keeps emitting the same instruction at the same relative position inside that function, So each one's opcode bytes are checked first.
namespace DataOffsets {
    struct RipOperand { uintptr_t offset; const char* opcode; int instrLen; int dispOffset; };

    constexpr RipOperand RingSlotArray   = { 0x2E,  "48 8D 05", 7, 3 }; // RingEnqueue  +0x2E : lea rax, RingSlot[]
    constexpr RipOperand CacheArr        = { 0x244, "48 8B 05", 7, 3 }; // HDResolve    +0x244: mov rax, cs:CacheArr
    constexpr RipOperand CacheBListHead  = { 0x33C, "4C 8B 05", 7, 3 }; // HDResolve    +0x33C: mov r8,  cs:CacheB listHead
    constexpr RipOperand HDFileCount     = { 0x154, "8B 1D",    6, 2 }; // HDResolve    +0x154: mov ebx, cs:bigfilehd.dat fileCount (Not +0x405 "inc"; That one counts allocated asset objects)
    constexpr RipOperand AsldListHead    = { 0x16,  "48 8B 05", 7, 3 }; // AsldEnqueue  +0x16 : mov rax, cs:AsldListHead
    constexpr RipOperand Bigfile         = { 0x20,  "48 8D 0D", 7, 3 }; // SyncRead     +0x20 : lea rcx, bigfile.x64.dat descriptor
    constexpr RipOperand BigfileLookup   = { 0x2A,  "E8",       5, 1 }; // SyncRead     +0x2A : call BigfileLookup
    constexpr RipOperand ArchiveFile     = { 0x47,  "4C 8B 15", 7, 3 }; // SyncRead     +0x47 : mov r10, cs:bigfile.x64.dat FILE*
    constexpr RipOperand AsyncError      = { 0x13A, "83 3D",    7, 2 }; // SyncRead     +0x13A: cmp cs:asyncError, 0
    constexpr RipOperand EngineAlloc     = { 0x44,  "E8",       5, 1 }; // LoadFileSync +0x44 : call EngineAlloc
    constexpr RipOperand GameFcloseCall  = { 0x31F, "E8",       5, 1 }; // AsldProcess  +0x31F: call fclose
}

// -- Pipeline Toggle ------------------------------------------------------
// Original Pipeline (AsldEnqueue/AsldCancel/SyncRead/LoadFileSync/FsOpen redirection for .x64.DRM/.x64.VRM/.SMF/etc.)
// Flip this to false to only replace Remastered assets.
constexpr bool kOriginalPipelineEnabled = true;

// -- Hook Installation Helpers --------------------------------------------------
// Resolves a pattern within the already-located .text section and logs the result.
// Returns 0 (and logs an explicit failure) if the pattern isn't found; Almost always means a future game update changed that function's actual code and not just its address, Then the signature needs to be re-derived.
static uintptr_t ResolvePattern(uintptr_t textBase, size_t textSize, const char* pattern, const char* name, uintptr_t exeBase) {
    uintptr_t address = PatternScanner::FindPattern(textBase, textSize, pattern);
    if (!address) {
        Log("[DefianceRMLoader] PATTERN NOT FOUND: %-20s (Game update likely changed this function)\n", name);
        return 0;
    }
    Log("[DefianceRMLoader] %-20s Pattern Matched at RVA: 0x%zX\n", name, address - exeBase);
    return address;
}

// Reads a RIP-relative operand inside funcAddr after confirming the instruction there is the one we expect. Returns 0 (and logs) on mismatch.
static uintptr_t ResolveRipOperand(uintptr_t funcAddr, const DataOffsets::RipOperand& op, const char* name, uintptr_t exeBase) {
    if (!funcAddr) return 0;
    uintptr_t instr = funcAddr + op.offset;
    if (!PatternScanner::MatchesAt(instr, op.opcode)) {
        Log("[DefianceRMLoader] OPCODE MISMATCH: %-20s (Expected %s at +0x%zX; Game update likely changed this function)\n", name, op.opcode, op.offset);
        return 0;
    }
    uintptr_t target = PatternScanner::ReadRIPRelative(instr, op.instrLen, op.dispOffset);
    Log("[DefianceRMLoader] %-20s at RVA: 0x%zX\n", name, target - exeBase);
    return target;
}

static bool CreateHookAtAddress(uintptr_t addr, uintptr_t exeBase, LPVOID hookFn, LPVOID* origOut, const char* name) {
    unsigned char* b = reinterpret_cast<unsigned char*>(addr);

    Log("[DefianceRMLoader] %-20s RVA: 0x%zX | bytes: %02X %02X %02X %02X %02X %02X\n", name, addr - exeBase, b[0], b[1], b[2], b[3], b[4], b[5]);

    MH_STATUS status = MH_CreateHook(reinterpret_cast<LPVOID>(addr), hookFn, origOut);
    if (status != MH_OK) {
        Log("[DefianceRMLoader] FAILED to hook %s: %s\n", name, MH_StatusToString(status));
        return false;
    }
    return true;
}

// -- Public Interface ----------------------------------------------------------
bool HooksInstall() {
    wchar_t exePath[MAX_PATH];
    GetModuleFileNameW(nullptr, exePath, MAX_PATH);
    g_GameDir = fs::path(exePath).parent_path();
    g_ModsDir = g_GameDir / "mods";

    if (!fs::exists(g_ModsDir)) {
        std::error_code ec;
        fs::create_directory(g_ModsDir, ec);
    }

    InitializeCriticalSection(&g_HDLock);
    InitializeCriticalSection(&g_AsldLock);

    Log("[DefianceRMLoader] Game dir  : %ls\n", g_GameDir.wstring().c_str());
    Log("[DefianceRMLoader] Mods dir  : %ls\n", g_ModsDir.wstring().c_str());

    if (MH_Initialize() != MH_OK) {
        Log("[DefianceRMLoader] MH_Initialize failed\n");
        return false;
    }

    HMODULE   hExe    = GetModuleHandleW(nullptr);
    uintptr_t exeBase = (uintptr_t)hExe;

    uintptr_t textBase = 0;
    size_t    textSize = 0;
    if (!PatternScanner::GetTextSection(hExe, textBase, textSize)) {
        Log("[DefianceRMLoader] Failed to locate .text section; Cannot pattern scan!\n");
        return false;
    }
    Log("[DefianceRMLoader] .text section: Base - 0x%zX | Size - 0x%zX\n", textBase, textSize);

    // -- Resolve all hooked function addresses via byte pattern scan ---------
    auto scanStart = std::chrono::high_resolution_clock::now();

    uintptr_t asldEnqueueAddress  = 0;
    uintptr_t asldCancelAddress   = 0;
    uintptr_t syncReadAddress     = 0;
    uintptr_t loadFileSyncAddress = 0;
    uintptr_t fsOpenAddress       = 0;
    if (kOriginalPipelineEnabled) {
        asldEnqueueAddress  = ResolvePattern(textBase, textSize, Patterns::AsldEnqueue,  "AsldEnqueue",    exeBase);
        asldCancelAddress   = ResolvePattern(textBase, textSize, Patterns::AsldCancel,   "AsldCancel",     exeBase);
        syncReadAddress     = ResolvePattern(textBase, textSize, Patterns::SyncRead,     "SyncRead",       exeBase);
        loadFileSyncAddress = ResolvePattern(textBase, textSize, Patterns::LoadFileSync, "LoadFileSync",   exeBase);
        fsOpenAddress       = ResolvePattern(textBase, textSize, Patterns::FsOpen,       "FsOpen(common)", exeBase);
    } else { Log("[DefianceRMLoader] Original Pipeline is disabled in this loader build, Only Remastered assets will be replaced!\n"); }

    uintptr_t asldProcessAddress = ResolvePattern(textBase, textSize, Patterns::AsldProcess,  "AsldProcess",      exeBase); // Also needed for fclose
    uintptr_t hdResolveAddress   = ResolvePattern(textBase, textSize, Patterns::HDResolve,    "HDResolve",        exeBase);
    uintptr_t hdFinalizeAddress  = ResolvePattern(textBase, textSize, Patterns::HDFinalize,   "HDFinalize",       exeBase);
    uintptr_t hdParseAddress     = ResolvePattern(textBase, textSize, Patterns::HDParse,      "HDParse",          exeBase);
    uintptr_t ringEnqueueAddress = ResolvePattern(textBase, textSize, Patterns::RingEnqueue,  "RingEnqueue",      exeBase);
    uintptr_t skinChangeAddress  = ResolvePattern(textBase, textSize, Patterns::SkinChange,   "SkinChange",       exeBase);
    uintptr_t charInitAddress    = ResolvePattern(textBase, textSize, Patterns::CharInit,     "CharInit",         exeBase);
    uintptr_t gameFopenAddress   = ResolvePattern(textBase, textSize, Patterns::GameFopen,    "GameFopen(fopen)", exeBase);

    auto scanEnd = std::chrono::high_resolution_clock::now();
    Log("[DefianceRMLoader] Pattern scan completed in %lld ms\n", (long long)std::chrono::duration_cast<std::chrono::milliseconds>(scanEnd - scanStart).count());

    bool ok = hdResolveAddress && hdFinalizeAddress && hdParseAddress && ringEnqueueAddress && skinChangeAddress && charInitAddress && gameFopenAddress;
    if (kOriginalPipelineEnabled) { ok = ok && asldEnqueueAddress && asldCancelAddress && asldProcessAddress && syncReadAddress && loadFileSyncAddress && fsOpenAddress; }

    if (!ok) {
        Log("[DefianceRMLoader] One or more required patterns failed to resolve; Aborting hook installation!\n");
        return false;
    }

    // -- fopen / fclose -------------------------------------------------------
    // fclose is read from AsldProcess' "call fclose" and must start with fclose's prologue; Otherwise fall back to the 1.0.7 RVA (See Patterns::GameFcloseRVA).
    uintptr_t gameFcloseAddr = ResolveRipOperand(asldProcessAddress, DataOffsets::GameFcloseCall, "GameFclose(fclose)", exeBase);
    if (!gameFcloseAddr || !PatternScanner::MatchesAt(gameFcloseAddr, Patterns::GameFclosePrologue)) {
        gameFcloseAddr = exeBase + Patterns::GameFcloseRVA;
        Log("[DefianceRMLoader] GameFclose: Using the hardcoded 1.0.7 RVA 0x%zX\n", Patterns::GameFcloseRVA);
    }

    g_GameFopen  = reinterpret_cast<PFN_GameFopen>(gameFopenAddress);
    g_GameFclose = reinterpret_cast<PFN_GameFclose>(gameFcloseAddr);
    Log("[DefianceRMLoader] g_GameFopen resolved at RVA: 0x%zX\n",  gameFopenAddress - exeBase);
    Log("[DefianceRMLoader] g_GameFclose resolved at RVA: 0x%zX\n", gameFcloseAddr - exeBase);

    // -- Derive data addresses from RIP-relative operands ---------------------
    // See DataOffsets:: above for where each offset/instruction-length pair comes from.
    g_HDParseAddress        = hdParseAddress;
    g_RingSlotArrayAddress  = ResolveRipOperand(ringEnqueueAddress, DataOffsets::RingSlotArray,  "RingSlot Array",   exeBase);
    g_CacheArrAddress       = ResolveRipOperand(hdResolveAddress,   DataOffsets::CacheArr,       "CacheArr Pointer", exeBase);
    g_CacheBListHeadAddress = ResolveRipOperand(hdResolveAddress,   DataOffsets::CacheBListHead, "CacheB listHead",  exeBase);
    g_HDFileCountAddress    = ResolveRipOperand(hdResolveAddress,   DataOffsets::HDFileCount,    "HD File Count",    exeBase);

    if (kOriginalPipelineEnabled) {
        g_AsldListHeadAddress = ResolveRipOperand(asldEnqueueAddress,  DataOffsets::AsldListHead,  "ASLD Queue Head",  exeBase);
        g_BigfileAddress      = ResolveRipOperand(syncReadAddress,     DataOffsets::Bigfile,       "Bigfile",          exeBase);
        g_ArchiveFileAddress  = ResolveRipOperand(syncReadAddress,     DataOffsets::ArchiveFile,   "Bigfile FILE*",    exeBase);
        g_AsyncErrorAddress   = ResolveRipOperand(syncReadAddress,     DataOffsets::AsyncError,    "Async Error Flag", exeBase);
        g_BigfileLookup       = reinterpret_cast<PFN_BigfileLookup>(ResolveRipOperand(syncReadAddress,     DataOffsets::BigfileLookup, "BigfileLookup", exeBase));
        g_EngineAlloc         = reinterpret_cast<PFN_EngineAlloc>  (ResolveRipOperand(loadFileSyncAddress, DataOffsets::EngineAlloc,   "EngineAlloc",   exeBase));
        g_AsldProcess         = reinterpret_cast<PFN_AsldProcess>(asldProcessAddress);

        if (!g_AsldListHeadAddress || !g_BigfileAddress || !g_ArchiveFileAddress || !g_AsyncErrorAddress || !g_BigfileLookup || !g_EngineAlloc) {
            Log("[DefianceRMLoader] Original pipeline data failed to resolve; Aborting hook installation!\n");
            return false;
        }
    }

    if (!g_RingSlotArrayAddress) Log("[DefianceRMLoader] RingSlot Array failed to resolve; Remastered assets won't be replaced!\n");

    bool hooksOk = true;

    // -- CreateFile diagnostics hooks (by export name, always stable) --------
    hooksOk &= (MH_CreateHookApi(L"kernel32", "CreateFileW", &Hook_CreateFileW, reinterpret_cast<LPVOID*>(&g_OrigCreateFileW)) == MH_OK);
    hooksOk &= (MH_CreateHookApi(L"kernel32", "CreateFileA", &Hook_CreateFileA, reinterpret_cast<LPVOID*>(&g_OrigCreateFileA)) == MH_OK);

    if (!hooksOk) {
        Log("[DefianceRMLoader] Failed to hook CreateFile APIs!\n");
        return false;
    }

    // -- Game pipeline hooks (pattern-resolved addresses) ---------------------
    if (kOriginalPipelineEnabled) {
        hooksOk &= CreateHookAtAddress(asldEnqueueAddress,  exeBase, &Hook_AsldEnqueue,  reinterpret_cast<LPVOID*>(&g_OrigAsldEnqueue),  "AsldEnqueue");
        hooksOk &= CreateHookAtAddress(asldCancelAddress,   exeBase, &Hook_AsldCancel,   reinterpret_cast<LPVOID*>(&g_OrigAsldCancel),   "AsldCancel");
        hooksOk &= CreateHookAtAddress(syncReadAddress,     exeBase, &Hook_SyncRead,     reinterpret_cast<LPVOID*>(&g_OrigSyncRead),     "SyncRead");
        hooksOk &= CreateHookAtAddress(loadFileSyncAddress, exeBase, &Hook_LoadFileSync, reinterpret_cast<LPVOID*>(&g_OrigLoadFileSync), "LoadFileSync");
        hooksOk &= CreateHookAtAddress(fsOpenAddress,       exeBase, &Hook_FsOpen,       reinterpret_cast<LPVOID*>(&g_OrigFsOpen),       "FsOpen(common)");
    }
    hooksOk &= CreateHookAtAddress(hdResolveAddress,   exeBase, &Hook_HDResolve,   reinterpret_cast<LPVOID*>(&g_OrigHDResolve),   "HDResolve");
    hooksOk &= CreateHookAtAddress(hdFinalizeAddress,  exeBase, &Hook_HDFinalize,  reinterpret_cast<LPVOID*>(&g_OrigHDFinalize),  "HDFinalize");
    hooksOk &= CreateHookAtAddress(ringEnqueueAddress, exeBase, &Hook_RingEnqueue, reinterpret_cast<LPVOID*>(&g_OrigRingEnqueue), "RingEnqueue");
    hooksOk &= CreateHookAtAddress(skinChangeAddress,  exeBase, &Hook_SkinChange,  reinterpret_cast<LPVOID*>(&g_OrigSkinChange),  "SkinChange");
    hooksOk &= CreateHookAtAddress(charInitAddress,    exeBase, &Hook_CharInit,    reinterpret_cast<LPVOID*>(&g_OrigCharInit),    "CharInit");

    if (!hooksOk) {
        Log("[DefianceRMLoader] One or more hooks failed!\n");
        return false;
    }

    if (MH_EnableHook(MH_ALL_HOOKS) != MH_OK) {
        Log("[DefianceRMLoader] MH_EnableHook failed!\n");
        return false;
    }

    // All hooks live: Hook_FsOpen may now act on incoming fopen calls.
    g_HooksReady = true;

    Log("[DefianceRMLoader] All hooks enabled, Watching: \"%ls\" for modded assets!\n", g_ModsDir.wstring().c_str());
    return true;
}

void HooksUninstall() {
    g_HooksReady = false;
    MH_DisableHook(MH_ALL_HOOKS);
    MH_Uninitialize();
    DeleteCriticalSection(&g_HDLock);
    DeleteCriticalSection(&g_AsldLock);

    // Reset resolved addresses so a future reinstall (if ever supported) doesn't operate on stale pointers from a previous game session.
    g_RingSlotArrayAddress  = 0;
    g_CacheArrAddress       = 0;
    g_CacheBListHeadAddress = 0;
    g_HDFileCountAddress    = 0;
    g_AsldListHeadAddress   = 0;
    g_AsyncErrorAddress     = 0;
    g_BigfileAddress        = 0;
    g_ArchiveFileAddress    = 0;
    g_HDParseAddress        = 0;
    g_GameFopen             = nullptr;
    g_GameFclose            = nullptr;
    g_BigfileLookup         = nullptr;
    g_EngineAlloc           = nullptr;
    g_AsldProcess           = nullptr;
}
// ------------------------------------------------------------------------------
