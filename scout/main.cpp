// main.cpp - C4pt0r Scout: live memory capture for ROB RUN (Unity IL2CPP).
// Read-only external. Attaches to RobRun.exe, resolves Il2CppClass pointers
// from GameAssembly.dll metadata-usage slots (RVAs from rob-run-sdk dump),
// scans the GC heap for instances, dumps/decodes fields.
//
// Build: cl /EHsc /O2 /std:c++20 scout\main.cpp /Fe:C4pt0r-Scout.exe
// Run as administrator if the game is elevated.

#include "mem.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cmath>
#include <cinttypes>
#include <iostream>
#include <map>
#include <set>
#include <unordered_map>
#include <unordered_set>
#include <thread>

#pragma comment(lib, "user32.lib")

// ---------------------------------------------------------------- klass table
// TypeInfo slot RVAs inside GameAssembly.dll (from InsideExploit/rob-run-sdk
// build 27096853 script.json -> ScriptMetadata). Value at (base+rva) is the
// runtime Il2CppClass*.
struct KlassEntry { const char* name; uint64_t rva; };
static const KlassEntry kKlasses[] = {
    { "Game.Game",                          136118848 },
    { "Game.Battle.BattleEntitiesModel",    136698624 },
    { "Models.Models.WorldEntities.WorldEntitiesModel", 136589128 },
    { "Models.Models.BattleCharacter.BattleCharacterModel", 136675744 },
    { "Game.Battle.EntityModel.Player.PlayerEntityModel", 135819336 },
    { "Models.Models.TransformModel.TransformModel",     136120880 },
    { "Models.Models.TransformModel.CharacterTransformModel", 136185896 },
    { "Models.Models.Health.HealthModel",   136238352 },
    { "Models.Models.Car.CarModel",         135904600 },
    { "Models.Models.Helicopter.HelicopterModel", 135898896 },
    { "Models.Models.Vehicle.VehicleModel", 136417824 },
    { "Game.Battle.BattleEntitiesUpdater",  136699872 },
    { "Game.Battle.BattleModel",            136714424 },
    { "Game.GameModel",                     136122888 },
    { "Game.Battle.EntityModel.BattleCharacter.BattleCharacterEntityModel", 136670752 },
    { "Game.Battle.EntityModel.BattleCharacter.BattleCharacterClientModel", 136666592 },
    { "Game.Battle.EntityModel.BattleCharacter.PlayerSexEntityViewUpdater", 135848712 },
    { "Game.Global.EpicOnlineServices.EosGlobalModel", 135901472 },
    { "Cinemachine.CinemachineCore",        136233272 },
    { "Models.ReferencesProject.Descriptions.Inventory.InventoryItemDescriptions", 136888104 },
    { "Models.ReferencesProject.Descriptions.Weapon.WeaponDescriptions", 136548384 },
    { "UnityEngine.Transform",              136117648 },
    { "UnityEngine.Camera",                 135849928 },
    { "UnityEngine.GameObject",             136123696 },
};

// ------------------------------------------------------- BattleCharacterModel
// Field offsets from dump.cs build 27096853.
namespace BC {
    constexpr uintptr_t PrivateModel   = 0x10;
    constexpr uintptr_t Id             = 0x38;   // int
    constexpr uintptr_t Data           = 0x40;
    constexpr uintptr_t Config         = 0x48;
    constexpr uintptr_t Transform      = 0x58;   // ITransformModel
    constexpr uintptr_t ReplicatedXf   = 0x60;
    constexpr uintptr_t LastPosition   = 0x68;
    constexpr uintptr_t IsDead         = 0xF0;   // IPrimitiveModel<bool>
    constexpr uintptr_t Nickname       = 0x1C0;  // IPrimitiveModel<string>
    constexpr uintptr_t HasArmor       = 0x1B8;
    constexpr uintptr_t Role           = 0x210;  // IPrimitiveModel<PlayerRoleDescription>
    constexpr uintptr_t InVehicle      = 0x1D0;
}
namespace WEM { // WorldEntitiesModel dictionaries
    constexpr uintptr_t BattleChars    = 0x18;   // Dictionary<int,BattleCharacterModel>
    constexpr uintptr_t Loots          = 0x38;
    constexpr uintptr_t Vehicles       = 0x58;
    constexpr uintptr_t Cars           = 0x60;
    constexpr uintptr_t Helicopters    = 0x68;
}
namespace BEM { // BattleEntitiesModel
    constexpr uintptr_t Models         = 0x50;   // Dictionary<int,IEntityModel>
    constexpr uintptr_t WorldEntities  = 0x60;   // WorldEntitiesModel
    constexpr uintptr_t Player         = 0xD0;   // PlayerEntityModel
}

// ------------------------------------------------------------------ globals
static Process g_proc;
static const Process::Module* g_ga = nullptr;   // GameAssembly.dll
static std::map<std::string, uintptr_t> g_klassCache;

static bool isPtr(uintptr_t v) {
    return v > 0x10000 && v < 0x0000800000000000ull && !(v & 7);
}

static void hexline(uintptr_t addr, const void* buf, size_t n) {
    const uint8_t* b = (const uint8_t*)buf;
    for (size_t i = 0; i < n; i += 16) {
        printf("  %016" PRIx64 "  ", addr + i);
        for (size_t j = 0; j < 16 && i + j < n; ++j) printf("%02x ", b[i + j]);
        printf(" |");
        for (size_t j = 0; j < 16 && i + j < n; ++j) {
            uint8_t c = b[i + j];
            putchar(c >= 32 && c < 127 ? c : '.');
        }
        printf("|\n");
    }
}

static std::string shortName(const std::string& ns) {
    auto p = ns.find_last_of('.');
    return p == std::string::npos ? ns : ns.substr(p + 1);
}

// Read klass name: Il2CppClass.name is a const char* somewhere in the first
// ~0x20 qwords depending on Unity version. Scan candidates and validate.
static bool klassName(uintptr_t klass, char* out, size_t cap) {
    if (!isPtr(klass)) return false;
    for (int off = 0x08; off <= 0x28; off += 8) {
        uintptr_t p = g_proc.readOr<uintptr_t>(klass + off, 0);
        if (!isPtr(p)) continue;
        char buf[96]{};
        if (!g_proc.readCString(p, buf, sizeof(buf))) continue;
        // plausible managed name: ascii, has letters
        bool ok = buf[0] && std::isalpha((unsigned char)buf[0]);
        for (char* c = buf; *c && ok; ++c)
            if (!std::isalnum((unsigned char)*c) && *c != '_' && *c != '<' &&
                *c != '>' && *c != '`' && *c != '.' && *c != ',') ok = false;
        if (ok) { strncpy_s(out, cap, buf, _TRUNCATE); return true; }
    }
    return false;
}

// ------------------------------------------------------------- commands
static void cmdModules() {
    for (auto& m : g_proc.modules())
        printf("  %-40ls base=0x%016llx size=0x%zx\n",
               m.name.c_str(), (unsigned long long)m.base, m.size);
}

// Resolve TypeInfo slot -> Il2CppClass*. Slot lives in GameAssembly .data.
static uintptr_t resolveKlass(const KlassEntry& e, bool verbose = true) {
    if (!g_ga) { puts("  [!] GameAssembly.dll not found"); return 0; }
    uintptr_t slot = g_ga->base + e.rva;
    uintptr_t klass = g_proc.readOr<uintptr_t>(slot, 0);
    if (verbose)
        printf("  slot 0x%llx -> klass 0x%llx\n",
               (unsigned long long)slot, (unsigned long long)klass);
    if (!isPtr(klass)) {
        // maybe Address is a file offset, not RVA: try PE section map
        // (fallback: also try base + rva - imageBaseDelta handled below)
        puts("  [!] slot did not contain a pointer — RVA base may differ");
        return 0;
    }
    char nm[96]{};
    if (klassName(klass, nm, sizeof(nm)))
        printf("  klass name: %s\n", nm);
    else
        puts("  [!] could not read klass name (layout?)");
    return klass;
}

static const KlassEntry* findKlassEntry(const char* name) {
    for (auto& k : kKlasses)
        if (!_stricmp(k.name, name)) return &k;
    return nullptr;
}

static void cmdKlass(const char* name) {
    const KlassEntry* e = findKlassEntry(name);
    if (!e) { printf("  [!] unknown class '%s'\n", name); return; }
    uintptr_t k = resolveKlass(*e);
    if (k) g_klassCache[name] = k;
}

// Scan committed RW private regions for objects whose klass ptr matches.
static void cmdFind(const char* name, int maxHits) {
    auto it = g_klassCache.find(name);
    if (it == g_klassCache.end()) {
        const KlassEntry* e = findKlassEntry(name);
        if (!e) { printf("  [!] unknown class '%s'\n", name); return; }
        uintptr_t k = resolveKlass(*e, false);
        if (!k) return;
        g_klassCache[name] = k;
        it = g_klassCache.find(name);
    }
    uintptr_t klass = it->second;
    printf("  scanning heap for klass 0x%llx (%s)...\n",
           (unsigned long long)klass, name);

    auto regions = g_proc.committedRegions();
    printf("  %zu candidate regions\n", regions.size());

    std::vector<uint8_t> buf(1 << 20);
    std::vector<uintptr_t> hits;
    size_t scanned = 0;
    for (auto& r : regions) {
        for (uintptr_t off = 0; off < r.size && hits.size() < (size_t)maxHits; ) {
            size_t want = std::min<size_t>(buf.size(), r.size - off);
            if (!g_proc.readRaw(r.base + off, buf.data(), want)) { off += want; continue; }
            scanned += want;
            // scan qwords; overlap 8 bytes between chunks for boundary hits
            for (size_t i = 0; i + 8 <= want; i += 8) {
                uintptr_t v;
                memcpy(&v, buf.data() + i, 8);
                if (v == klass) {
                    uintptr_t addr = r.base + off + i;
                    if (addr % 16 == 0) hits.push_back(addr);
                }
            }
            off += want - 8;
        }
        if (hits.size() >= (size_t)maxHits) break;
    }
    printf("  scanned %.1f MB, %zu hits (16-aligned)\n",
           scanned / 1048576.0, hits.size());
    for (size_t i = 0; i < hits.size() && i < 64; ++i)
        printf("  [%zu] 0x%016llx\n", i, (unsigned long long)hits[i]);
    if (hits.size() > 64) printf("  ... %zu more\n", hits.size() - 64);
}

static void cmdDump(uintptr_t addr, int nq) {
    std::vector<uint8_t> buf(nq * 8);
    if (!g_proc.readRaw(addr, buf.data(), buf.size())) { puts("  [!] read failed"); return; }
    hexline(addr, buf.data(), buf.size());
    printf("  qwords:\n");
    for (int i = 0; i < nq; ++i) {
        uintptr_t v; memcpy(&v, buf.data() + i * 8, 8);
        printf("    +0x%02x: 0x%016llx%s\n", i * 8,
               (unsigned long long)v, isPtr(v) ? "  (ptr?)" : "");
    }
}

static void cmdStr(uintptr_t addr) {
    std::string s = g_proc.readIl2CppString(addr);
    printf("  \"%s\"\n", s.c_str());
}

// Probe object: dump fields; for pointer fields try Il2CppString and klass name.
static void cmdProbe(uintptr_t addr, int nf) {
    printf("  object @ 0x%llx\n", (unsigned long long)addr);
    uintptr_t klass = g_proc.readOr<uintptr_t>(addr, 0);
    printf("  klass = 0x%llx", (unsigned long long)klass);
    char nm[96]{};
    if (klassName(klass, nm, sizeof(nm))) printf("  (%s)", nm);
    printf("\n");
    for (int i = 0; i < nf; ++i) {
        uintptr_t v = g_proc.readOr<uintptr_t>(addr + 0x10 + i * 8, 0);
        printf("  +0x%02zx: 0x%016llx", (size_t)(0x10 + i * 8), (unsigned long long)v);
        if (isPtr(v)) {
            std::string s = g_proc.readIl2CppString(v);
            if (!s.empty() && s.size() < 80) printf("  str=\"%s\"", s.c_str());
            else {
                char kn[96]{};
                if (klassName(v, kn, sizeof(kn))) printf("  obj(%s)", kn);
            }
        }
        printf("\n");
    }
}

// Dictionary<int,T> where T is a reference: entries stride 24
// {u32 hashCode, i32 next, i32 key, pad, T value@16}
static void cmdDict(uintptr_t dictAddr, int maxRows) {
    uintptr_t buckets = g_proc.readOr<uintptr_t>(dictAddr + 0x10, 0);
    uintptr_t entries = g_proc.readOr<uintptr_t>(dictAddr + 0x18, 0);
    int32_t    count   = g_proc.readOr<int32_t>(dictAddr + 0x20, -1);
    printf("  buckets=0x%llx entries=0x%llx count=%d\n",
           (unsigned long long)buckets, (unsigned long long)entries, count);
    if (!entries || count < 0 || count > 100000) { puts("  [!] bad dict header"); return; }

    // entries array: vector data starts at +0x20
    int shown = 0;
    for (int i = 0; i < count && shown < maxRows; ++i) {
        uintptr_t e = entries + 0x20 + (uintptr_t)i * 24;
        int32_t hash = g_proc.readOr<int32_t>(e, -1);
        int32_t next = g_proc.readOr<int32_t>(e + 4, -1);
        int32_t key  = g_proc.readOr<int32_t>(e + 8, 0);
        uintptr_t val = g_proc.readOr<uintptr_t>(e + 16, 0);
        if (hash < 0) continue; // free slot
        printf("  key=%d val=0x%016llx (next=%d)\n", key,
               (unsigned long long)val, next);
        ++shown;
    }
    printf("  (%d rows shown)\n", shown);
}

// Decode a BattleCharacterModel into readable fields (best-effort chains).
static void cmdChar(uintptr_t addr) {
    int32_t id = g_proc.readOr<int32_t>(addr + BC::Id, -1);
    uintptr_t nickM = g_proc.readOr<uintptr_t>(addr + BC::Nickname, 0);
    uintptr_t roleM = g_proc.readOr<uintptr_t>(addr + BC::Role, 0);
    uintptr_t deadM = g_proc.readOr<uintptr_t>(addr + BC::IsDead, 0);
    uintptr_t xfM   = g_proc.readOr<uintptr_t>(addr + BC::Transform, 0);
    printf("  char @0x%llx id=%d\n", (unsigned long long)addr, id);
    printf("    nickname model=0x%llx role model=0x%llx dead model=0x%llx xf model=0x%llx\n",
           (unsigned long long)nickM, (unsigned long long)roleM,
           (unsigned long long)deadM, (unsigned long long)xfM);

    // nickname: IPrimitiveModel<string> -> impl -> try value at +0x10/+0x18
    if (isPtr(nickM)) {
        for (uintptr_t off : {0x10ull, 0x18ull}) {
            uintptr_t inner = g_proc.readOr<uintptr_t>(nickM + off, 0);
            if (!isPtr(inner)) continue;
            std::string s = g_proc.readIl2CppString(inner);
            if (!s.empty()) { printf("    nickname=\"%s\"\n", s.c_str()); break; }
            // maybe inner is IPrimitiveData -> +0x10 again
            uintptr_t inner2 = g_proc.readOr<uintptr_t>(inner + 0x10, 0);
            if (isPtr(inner2)) {
                s = g_proc.readIl2CppString(inner2);
                if (!s.empty()) { printf("    nickname=\"%s\"\n", s.c_str()); break; }
            }
        }
    }
    // role: enum-ish -> read int candidates
    if (isPtr(roleM)) {
        for (uintptr_t off : {0x10ull, 0x18ull, 0x20ull}) {
            int32_t v = g_proc.readOr<int32_t>(roleM + off, -999);
            if (v >= 0 && v < 64) printf("    role?+0x%llx = %d\n",
                (unsigned long long)off, v);
        }
    }
    // transform -> pos: dump impl chain raw for live refinement
    if (isPtr(xfM)) {
        printf("    transform impl fields:\n");
        for (int i = 0; i < 8; ++i) {
            uintptr_t p = g_proc.readOr<uintptr_t>(xfM + 0x10 + i * 8, 0);
            printf("      +0x%02x -> 0x%016llx\n", 0x10 + i * 8,
                   (unsigned long long)p);
            if (!isPtr(p)) continue;
            // primitive data impl: try float at +0x10
            float f = g_proc.readOr<float>(p + 0x10, NAN);
            if (!std::isnan(f) && std::abs(f) < 1e6f && std::abs(f) > 1e-6f)
                printf("        +0x10 float = %.3f\n", f);
        }
    }
}

namespace BEU { // BattleEntitiesUpdater
    constexpr uintptr_t CharViews   = 0x110;  // Dictionary<int,BattleCharacterEntityView>
    constexpr uintptr_t CarViews    = 0x118;
    constexpr uintptr_t HeliViews   = 0x120;
}
namespace BCV { // BattleCharacterEntityView (dump.cs build 27096853)
    constexpr uintptr_t HeadPosition = 0xE8;  // Transform (head bone)
    constexpr uintptr_t SpineBeh     = 0xF8;
    constexpr uintptr_t NeckBeh      = 0x100;
    constexpr uintptr_t HeadBeh      = 0x108;
}
// Unity native transform hierarchy (from UC research, this engine build)
namespace UTR {
    constexpr uintptr_t CachedPtr   = 0x10;   // managed wrapper -> native obj
    constexpr uintptr_t Hierarchy   = 0x28;   // native -> TransformHierarchy
    constexpr uintptr_t Matrices    = 0x18;   // hierarchy -> TRS array
    constexpr uintptr_t Parents     = 0x20;   // hierarchy -> parent indices
    constexpr uintptr_t Pointers    = 0x30;   // hierarchy -> node ptrs
    constexpr uintptr_t Count       = 0x38;   // hierarchy -> int count
    constexpr uintptr_t NodeIndex   = 0x30;   // native -> own index
    constexpr size_t    TrsStride   = 48;     // pos3 + rot4 + scale3 + pad
}

// ------------------------------------------------------------ dict + decode
// Dictionary<int,TRef>: fields from 0x10
//   _buckets@0x10 _entries@0x18 _count@0x20
// Entry<int,ref>: {u32 hashCode, i32 next, i32 key, pad, ref value@16} = 24B
struct DictRow { int32_t key; uintptr_t value; };

static bool dictRows(uintptr_t dictAddr, std::vector<DictRow>& out, int cap = 4096) {
    out.clear();
    uintptr_t entries = g_proc.readOr<uintptr_t>(dictAddr + 0x18, 0);
    int32_t    count   = g_proc.readOr<int32_t>(dictAddr + 0x20, -1);
    if (!entries || count <= 0 || count > cap) return false;
    // sanity: entries is an Il2CppArray, max_length @0x18 (u64)
    uint64_t maxLen = g_proc.readOr<uint64_t>(entries + 0x18, 0);
    if (maxLen < (uint64_t)count || maxLen > 0x100000) return false;
    for (int32_t i = 0; i < count; ++i) {
        uintptr_t e = entries + 0x20 + (uintptr_t)i * 24;
        int32_t hash = g_proc.readOr<int32_t>(e, -1);
        if (hash < 0) continue;
        DictRow r;
        r.key   = g_proc.readOr<int32_t>(e + 8, 0);
        r.value = g_proc.readOr<uintptr_t>(e + 16, 0);
        if (isPtr(r.value)) out.push_back(r);
    }
    return true;
}

// Deep string probe: IPrimitiveModel<string> impls vary — try Il2CppString at
// several depths and pick the first that parses.
static std::string readStringDeep(uintptr_t modelAddr, int depth = 3) {
    if (!isPtr(modelAddr)) return {};
    uintptr_t cur = modelAddr;
    for (int d = 0; d < depth; ++d) {
        for (uintptr_t off : {0x10ull, 0x18ull, 0x20ull}) {
            uintptr_t p = g_proc.readOr<uintptr_t>(cur + off, 0);
            if (!isPtr(p)) continue;
            std::string s = g_proc.readIl2CppString(p);
            if (!s.empty() && s.size() < 96) return s;
        }
        // descend: primitive data impl usually holds value at +0x10
        uintptr_t nxt = g_proc.readOr<uintptr_t>(cur + 0x10, 0);
        if (!isPtr(nxt) || nxt == cur) break;
        cur = nxt;
    }
    return {};
}

// Read a primitive bool/int through IPrimitiveModel-ish wrappers.
static bool readPrimInt(uintptr_t modelAddr, int& out, int depth = 3) {
    if (!isPtr(modelAddr)) return false;
    uintptr_t cur = modelAddr;
    for (int d = 0; d < depth; ++d) {
        for (uintptr_t off : {0x10ull, 0x18ull, 0x20ull}) {
            int32_t v = g_proc.readOr<int32_t>(cur + off, 0x7FFFFFFF);
            if (v != 0x7FFFFFFF && v >= -1 && v <= 100000) { out = v; return true; }
        }
        uintptr_t nxt = g_proc.readOr<uintptr_t>(cur + 0x10, 0);
        if (!isPtr(nxt) || nxt == cur) break;
        cur = nxt;
    }
    return false;
}

struct Vec3f { float x, y, z; };

// Position: BattleCharacterModel.Transform -> impl.
// CharacterTransformModel stores X/Y/Z floats @0x10/0x14/0x18 directly.
// TransformModel wraps IPrimitiveData<float> @0x10/0x18/0x20 (extra hop).
static bool readCharPos(uintptr_t charAddr, Vec3f& pos) {
    uintptr_t xf = g_proc.readOr<uintptr_t>(charAddr + BC::Transform, 0);
    if (!isPtr(xf)) return false;

    // direct floats (CharacterTransformModel)
    float x = g_proc.readOr<float>(xf + 0x10, NAN);
    float y = g_proc.readOr<float>(xf + 0x14, NAN);
    float z = g_proc.readOr<float>(xf + 0x18, NAN);
    auto sane = [](float v) { return !std::isnan(v) && std::abs(v) < 1e6f && std::abs(v) > 1e-4f; };
    if (sane(x) && sane(y) && sane(z)) {
        pos = { x, y, z };
        return true;
    }
    // TransformModel: _x/_y/_z are IPrimitiveData<float> ptrs @0x10/0x18/0x20
    float fx[3]{}; bool ok = true;
    const uintptr_t offs[3] = { 0x10, 0x18, 0x20 };
    for (int i = 0; i < 3; ++i) {
        uintptr_t data = g_proc.readOr<uintptr_t>(xf + offs[i], 0);
        if (!isPtr(data)) { ok = false; break; }
        fx[i] = g_proc.readOr<float>(data + 0x10, NAN);
        if (!sane(fx[i])) { ok = false; break; }
    }
    if (ok) { pos = { fx[0], fx[1], fx[2] }; return true; }
    return false;
}

static void cmdCharFull(uintptr_t addr) {
    int32_t id = g_proc.readOr<int32_t>(addr + BC::Id, -1);
    std::string nick = readStringDeep(g_proc.readOr<uintptr_t>(addr + BC::Nickname, 0));
    int role = -1;
    readPrimInt(g_proc.readOr<uintptr_t>(addr + BC::Role, 0), role);
    int dead = -1;
    readPrimInt(g_proc.readOr<uintptr_t>(addr + BC::IsDead, 0), dead);
    Vec3f pos{};
    bool hasPos = readCharPos(addr, pos);

    printf("  char @0x%llx\n", (unsigned long long)addr);
    printf("    id=%d nick=\"%s\" role=%d dead=%d\n", id, nick.c_str(), role, dead);
    if (hasPos) printf("    pos = %.2f, %.2f, %.2f\n", pos.x, pos.y, pos.z);
    else        printf("    pos = ? (transform chain unresolved — probe it)\n");
}

// BattleEntitiesModel -> WorldEntitiesModel._battleCharacters -> table
static void cmdPlayers(uintptr_t bemAddr, int maxRows) {
    uintptr_t wem = g_proc.readOr<uintptr_t>(bemAddr + BEM::WorldEntities, 0);
    printf("  BattleEntitiesModel @0x%llx\n", (unsigned long long)bemAddr);
    printf("    _worldEntitiesModel = 0x%llx\n", (unsigned long long)wem);
    if (!isPtr(wem)) { puts("  [!] no world entities model"); return; }

    uintptr_t dict = g_proc.readOr<uintptr_t>(wem + WEM::BattleChars, 0);
    std::vector<DictRow> rows;
    if (!dictRows(dict, rows)) { puts("  [!] battleCharacters dict unreadable"); return; }
    printf("    battleCharacters: %zu entries\n", rows.size());

    int shown = 0;
    for (auto& r : rows) {
        if (shown++ >= maxRows) break;
        cmdCharFull(r.value);
    }
    if ((int)rows.size() > shown) printf("  ... %zu more\n", rows.size() - shown);
}

// Dump BattleEntitiesModel header: models dict size, player ptr
static void cmdBem(uintptr_t addr) {
    uintptr_t models = g_proc.readOr<uintptr_t>(addr + BEM::Models, 0);
    uintptr_t player = g_proc.readOr<uintptr_t>(addr + BEM::Player, 0);
    uintptr_t wem    = g_proc.readOr<uintptr_t>(addr + BEM::WorldEntities, 0);
    printf("  BEM @0x%llx\n", (unsigned long long)addr);
    printf("    _models dict=0x%llx  _worldEntities=0x%llx  Player=0x%llx\n",
           (unsigned long long)models, (unsigned long long)wem,
           (unsigned long long)player);
    if (isPtr(models)) {
        std::vector<DictRow> rows;
        if (dictRows(models, rows, 8192)) {
            printf("    _models: %zu entities\n", rows.size());
            // census by klass name (first 40)
            std::map<std::string, int> census;
            int n = 0;
            for (auto& r : rows) {
                if (++n > 400) break;
                char kn[96]{};
                uintptr_t k = g_proc.readOr<uintptr_t>(r.value, 0);
                if (klassName(k, kn, sizeof(kn))) census[kn]++;
            }
            for (auto& [nm, c] : census)
                printf("      %-60s %d\n", nm.c_str(), c);
        }
    }
}

// ---- view-side (render) decode: BattleCharacterEntityView -> Transform hierarchy
struct Trs { Vec3f pos; float qx, qy, qz, qw; Vec3f scale; }; // 48 bytes w/ pad

static Vec3f quatRotate(const Trs& t, Vec3f v) {
    // v' = q * (v * scale)
    v.x *= t.scale.x; v.y *= t.scale.y; v.z *= t.scale.z;
    float x = t.qx, y = t.qy, z = t.qz, w = t.qw;
    // t = 2 * cross(q.xyz, v)
    float tx = 2.f * (y * v.z - z * v.y);
    float ty = 2.f * (z * v.x - x * v.z);
    float tz = 2.f * (x * v.y - y * v.x);
    return {
        v.x + w * tx + (y * tz - z * ty) + t.pos.x,
        v.y + w * ty + (z * tx - x * tz) + t.pos.y,
        v.z + w * tz + (x * ty - y * tx) + t.pos.z,
    };
}

// managed UnityEngine.Transform wrapper -> world position via native hierarchy
static bool transformWorldPos(uintptr_t managedTf, Vec3f& out) {
    uintptr_t native = g_proc.readOr<uintptr_t>(managedTf + UTR::CachedPtr, 0);
    if (!isPtr(native)) return false;
    uintptr_t hier = g_proc.readOr<uintptr_t>(native + UTR::Hierarchy, 0);
    if (!isPtr(hier)) return false;
    int32_t count = g_proc.readOr<int32_t>(hier + UTR::Count, 0);
    int32_t index = g_proc.readOr<int32_t>(native + UTR::NodeIndex, -1);
    uintptr_t mats   = g_proc.readOr<uintptr_t>(hier + UTR::Matrices, 0);
    uintptr_t parents= g_proc.readOr<uintptr_t>(hier + UTR::Parents, 0);
    if (count < 1 || count > 4096 || index < 0 || index >= count ||
        !isPtr(mats) || !isPtr(parents)) return false;

    // read TRS array + parent indices
    std::vector<Trs> trs(count);
    std::vector<int32_t> par(count);
    if (!g_proc.readRaw(mats, trs.data(), count * UTR::TrsStride) ||
        !g_proc.readRaw(parents, par.data(), count * 4)) return false;

    // p = local pos of node; walk ancestors upward applying each TRS
    Vec3f p = { trs[index].pos.x, trs[index].pos.y, trs[index].pos.z };
    int32_t cur = par[index];
    int guard = 0;
    while (cur >= 0 && cur < count && guard++ < count) {
        p = quatRotate(trs[cur], p);
        cur = par[cur];
    }
    out = p;
    return true;
}

// view -> head world pos (HeadPosition transform @0xE8)
static bool viewHeadPos(uintptr_t view, Vec3f& out) {
    uintptr_t headTf = g_proc.readOr<uintptr_t>(view + BCV::HeadPosition, 0);
    if (!isPtr(headTf)) return false;
    return transformWorldPos(headTf, out);
}

// BattleEntitiesUpdater -> _characterEntityViews dict -> per-view head pos
static void cmdViews(uintptr_t updaterAddr, int maxRows) {
    uintptr_t dict = g_proc.readOr<uintptr_t>(updaterAddr + BEU::CharViews, 0);
    printf("  BattleEntitiesUpdater @0x%llx\n", (unsigned long long)updaterAddr);
    printf("    _characterEntityViews dict = 0x%llx\n", (unsigned long long)dict);
    if (!isPtr(dict)) { puts("  [!] no dict"); return; }

    std::vector<DictRow> rows;
    if (!dictRows(dict, rows)) { puts("  [!] dict unreadable"); return; }
    printf("    %zu character views\n", rows.size());

    int shown = 0;
    for (auto& r : rows) {
        if (shown++ >= maxRows) break;
        Vec3f hp{};
        bool ok = viewHeadPos(r.value, hp);
        char kn[96]{};
        uintptr_t k = g_proc.readOr<uintptr_t>(r.value, 0);
        klassName(k, kn, sizeof(kn));
        printf("    id=%-6d view=0x%llx %-40s head=%s",
               r.key, (unsigned long long)r.value, kn,
               ok ? "" : "?");
        if (ok) printf(" %.1f, %.1f, %.1f", hp.x, hp.y, hp.z);
        printf("\n");
    }
    if ((int)rows.size() > shown) printf("  ... %zu more\n", rows.size() - shown);
}

// single view -> head/spine world positions
static void cmdVpos(uintptr_t viewAddr) {
    printf("  view @0x%llx\n", (unsigned long long)viewAddr);
    // head via HeadPosition transform
    Vec3f hp{};
    if (viewHeadPos(viewAddr, hp))
        printf("    head  = %.2f, %.2f, %.2f\n", hp.x, hp.y, hp.z);
    else puts("    head  = ? (transform chain unresolved)");
    // spine via SpineAdaptationManualBehavior._boneTarget @ +0x28
    uintptr_t spine = g_proc.readOr<uintptr_t>(viewAddr + BCV::SpineBeh, 0);
    if (isPtr(spine)) {
        uintptr_t bone = g_proc.readOr<uintptr_t>(spine + 0x28, 0);
        Vec3f sp{};
        if (isPtr(bone) && transformWorldPos(bone, sp))
            printf("    spine = %.2f, %.2f, %.2f\n", sp.x, sp.y, sp.z);
    }
}

// ---- map: full object-graph crawler -> JSONL asset dump
// BFS from a root object; every managed object gets klass name + field scan.
// Pointer fields that resolve to another managed object are followed (depth
// limited); strings and scalars recorded inline. Output = complete live map.
struct MapNode { uintptr_t addr; int depth; };

static std::string jsonEsc(const std::string& s) {
    std::string o; o.reserve(s.size() + 8);
    for (char c : s) {
        if (c == '"' || c == '\\') { o += '\\'; o += c; }
        else if ((unsigned char)c < 0x20) { char b[8]; snprintf(b, 8, "\\u%04x", c); o += b; }
        else o += c;
    }
    return o;
}

static void cmdMap(uintptr_t root, int maxDepth, int maxNodes, const char* outPath) {
    if (!isPtr(root)) { puts("  [!] bad root"); return; }
    FILE* f = nullptr;
    if (outPath) fopen_s(&f, outPath, "w");
    if (!f) fopen_s(&f, "map.jsonl", "w");
    if (!f) { puts("  [!] cannot open output"); return; }

    std::unordered_map<uintptr_t, std::string> kcache;
    auto kname = [&](uintptr_t k) -> const std::string& {
        auto it = kcache.find(k);
        if (it != kcache.end()) return it->second;
        char nm[96]{};
        std::string s = klassName(k, nm, sizeof(nm)) ? nm : "?";
        return kcache.emplace(k, std::move(s)).first->second;
    };

    std::unordered_set<uintptr_t> seen;
    std::vector<MapNode> q{ { root, 0 } };
    std::map<std::string, int> hist;
    size_t nodes = 0, edges = 0;
    const int FIELD_LO = 0x10, FIELD_HI = 0x400;

    while (!q.empty() && (int)nodes < maxNodes) {
        MapNode n = q.back(); q.pop_back();
        if (!seen.insert(n.addr).second) continue;
        ++nodes;

        uintptr_t klass = g_proc.readOr<uintptr_t>(n.addr, 0);
        const std::string& kn = kname(klass);
        hist[kn]++;

        // write node header
        fprintf(f, "{\"a\":\"0x%llx\",\"k\":\"%s\",\"d\":%d,\"f\":{",
                (unsigned long long)n.addr, jsonEsc(kn).c_str(), n.depth);

        bool first = true;
        for (uintptr_t off = FIELD_LO; off < FIELD_HI; off += 8) {
            uintptr_t v = g_proc.readOr<uintptr_t>(n.addr + off, 0);
            if (!v) continue;
            if (!first) fputc(',', f);
            first = false;
            fprintf(f, "\"%x\":", (unsigned)off);

            if (isPtr(v)) {
                // string?
                std::string s = g_proc.readIl2CppString(v);
                if (!s.empty() && s.size() < 200) {
                    fprintf(f, "\"str:%s\"", jsonEsc(s).c_str());
                    continue;
                }
                // managed object? (klass ptr resolves to a name)
                uintptr_t vk = g_proc.readOr<uintptr_t>(v, 0);
                char kn2[96]{};
                if (isPtr(vk) && klassName(vk, kn2, sizeof(kn2))) {
                    fprintf(f, "\"obj:%s@0x%llx\"", jsonEsc(kn2).c_str(),
                            (unsigned long long)v);
                    ++edges;
                    if (n.depth < maxDepth && q.size() < (size_t)maxNodes * 4)
                        q.push_back({ v, n.depth + 1 });
                    continue;
                }
                fprintf(f, "\"ptr:0x%llx\"", (unsigned long long)v);
            } else {
                // scalar: low dword as int + float interpretations
                int32_t lo = (int32_t)(v & 0xFFFFFFFF);
                float flo; memcpy(&flo, &lo, 4);
                fprintf(f, "\"i:%d,f:%.4g\"", lo, flo);
            }
        }
        fprintf(f, "}}\n");
        if (nodes % 500 == 0) {
            printf("  ... %zu nodes, %zu queued, %zu classes\n",
                   nodes, q.size(), hist.size());
            fflush(stdout);
        }
    }
    fclose(f);

    printf("  map done: %zu nodes, %zu edges, %zu classes -> %s\n",
           nodes, edges, hist.size(), outPath ? outPath : "map.jsonl");
    // top classes
    std::vector<std::pair<std::string,int>> v(hist.begin(), hist.end());
    std::sort(v.begin(), v.end(), [](auto&a, auto&b){return a.second>b.second;});
    for (size_t i = 0; i < v.size() && i < 40; ++i)
        printf("    %-58s %d\n", v[i].first.c_str(), v[i].second);
}

// deterministic root chain (no heap scan):
//   Game -> GameModel@0xD8 -> BattleModel@0x10 -> BattleEntitiesModel@0x90
namespace ROOT {
    constexpr uintptr_t Game_GameModel      = 0xD8;
    constexpr uintptr_t GM_BattleModel      = 0x10;
    constexpr uintptr_t BM_BattleEntities   = 0x90;
    constexpr uintptr_t BM_PlayerRotInput   = 0x40;
    constexpr uintptr_t BM_PlayerMoveInput  = 0x48;
    constexpr uintptr_t BM_BattleInput      = 0x50;
    constexpr uintptr_t BM_AimTarget        = 0x198;
    constexpr uintptr_t BM_CharacterSlots   = 0x248;
    constexpr uintptr_t BM_Vehicles         = 0x338;
    constexpr uintptr_t BM_BattleCamera     = 0x358;
    constexpr uintptr_t BM_CharsInVehicles  = 0x398;
    constexpr uintptr_t BM_PartyAccess      = 0x448;
    constexpr uintptr_t BM_VisibleRobbers   = 0x5B0;
}

// chain <Game addr>: resolve full deterministic path to battle state
static void cmdChain(uintptr_t gameAddr) {
    printf("  Game @0x%llx\n", (unsigned long long)gameAddr);
    uintptr_t gm = g_proc.readOr<uintptr_t>(gameAddr + ROOT::Game_GameModel, 0);
    printf("    GameModel            = 0x%llx\n", (unsigned long long)gm);
    if (!isPtr(gm)) { puts("  [!] no GameModel (in match/menu?)"); return; }
    uintptr_t bm = g_proc.readOr<uintptr_t>(gm + ROOT::GM_BattleModel, 0);
    printf("    BattleModel          = 0x%llx\n", (unsigned long long)bm);
    if (!isPtr(bm)) { puts("  [!] no BattleModel (not in match — lobby?)"); return; }
    uintptr_t bem = g_proc.readOr<uintptr_t>(bm + ROOT::BM_BattleEntities, 0);
    printf("    BattleEntitiesModel  = 0x%llx\n", (unsigned long long)bem);
    printf("    PlayerRotInput       = 0x%llx\n",
           (unsigned long long)g_proc.readOr<uintptr_t>(bm + ROOT::BM_PlayerRotInput, 0));
    printf("    PlayerMoveInput      = 0x%llx\n",
           (unsigned long long)g_proc.readOr<uintptr_t>(bm + ROOT::BM_PlayerMoveInput, 0));
    printf("    BattleInput          = 0x%llx\n",
           (unsigned long long)g_proc.readOr<uintptr_t>(bm + ROOT::BM_BattleInput, 0));
    printf("    AimTarget            = 0x%llx\n",
           (unsigned long long)g_proc.readOr<uintptr_t>(bm + ROOT::BM_AimTarget, 0));
    printf("    CharacterSlots       = 0x%llx\n",
           (unsigned long long)g_proc.readOr<uintptr_t>(bm + ROOT::BM_CharacterSlots, 0));
    printf("    VehiclesModel        = 0x%llx\n",
           (unsigned long long)g_proc.readOr<uintptr_t>(bm + ROOT::BM_Vehicles, 0));
    printf("    BattleCameraModel    = 0x%llx\n",
           (unsigned long long)g_proc.readOr<uintptr_t>(bm + ROOT::BM_BattleCamera, 0));
    printf("    CharsInVehicles      = 0x%llx\n",
           (unsigned long long)g_proc.readOr<uintptr_t>(bm + ROOT::BM_CharsInVehicles, 0));
    printf("    PartyAccess          = 0x%llx\n",
           (unsigned long long)g_proc.readOr<uintptr_t>(bm + ROOT::BM_PartyAccess, 0));
    printf("    VisibleRobbers       = 0x%llx\n",
           (unsigned long long)g_proc.readOr<uintptr_t>(bm + ROOT::BM_VisibleRobbers, 0));
    if (isPtr(bem)) puts("  -> use: players <bem> | bem <bem> | views <updater>");
}

// watch: refresh dump of an object's first fields
static void cmdWatch(uintptr_t addr, int nf, int ms) {
    printf("  watching 0x%llx @%dms — any key+enter stops\n",
           (unsigned long long)addr, ms);
    while (true) {
        printf("\r  ");
        for (int i = 0; i < nf; ++i) {
            uintptr_t v = g_proc.readOr<uintptr_t>(addr + 0x10 + i * 8, 0);
            printf("%llx ", (unsigned long long)v);
        }
        fflush(stdout);
        if ((GetAsyncKeyState(VK_RETURN) & 0x8000) ||
            (GetAsyncKeyState(VK_ESCAPE) & 0x8000)) { printf("\n"); break; }
        std::this_thread::sleep_for(std::chrono::milliseconds(ms));
    }
}

// launch: spawn ROB RUN.exe directly (no EAC bootstrapper) and grab a handle
// while suspended — tests whether the EAC driver protects exe-direct launches.
static bool cmdLaunch(const char* pathArg) {
    wchar_t exe[MAX_PATH]{};
    if (pathArg) {
        MultiByteToWideChar(CP_UTF8, 0, pathArg, -1, exe, MAX_PATH);
    } else {
        // default: steam install
        const wchar_t* cands[] = {
            L"C:\\Program Files (x86)\\Steam\\steamapps\\common\\Rob Run\\ROB RUN.exe",
            L"D:\\SteamLibrary\\steamapps\\common\\Rob Run\\ROB RUN.exe",
            L"E:\\SteamLibrary\\steamapps\\common\\Rob Run\\ROB RUN.exe",
        };
        bool found = false;
        for (auto c : cands) if (GetFileAttributesW(c) != INVALID_FILE_ATTRIBUTES) {
            wcscpy_s(exe, c); found = true; break;
        }
        if (!found) { puts("  [!] exe not found — pass full path: launch <path>"); return false; }
    }
    if (GetFileAttributesW(exe) == INVALID_FILE_ATTRIBUTES) {
        printf("  [!] not found: %ls\n", exe); return false;
    }
    // refuse if already running
    HANDLE s = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    PROCESSENTRY32W pe{ sizeof(pe) };
    DWORD existing = 0;
    if (Process32FirstW(s, &pe)) do {
        if (!_wcsicmp(pe.szExeFile, L"ROB RUN.exe")) { existing = pe.th32ProcessID; break; }
    } while (Process32NextW(s, &pe));
    CloseHandle(s);
    if (existing) { printf("  [!] already running pid=%lu — close it first\n", existing); return false; }

    STARTUPINFOW si{ sizeof(si) };
    PROCESS_INFORMATION pi{};
    wchar_t cmd[MAX_PATH * 2]{};
    swprintf_s(cmd, L"\"%s\"", exe);
    // EOS SDK NullClient: makes EOS_AntiCheatClient_* calls no-op.
    // Experiment — game may still be rejected server-side.
    SetEnvironmentVariableW(L"EOS_USE_ANTICHEATCLIENTNULL", L"1");
    if (!CreateProcessW(exe, cmd, nullptr, nullptr, FALSE,
                        CREATE_SUSPENDED, nullptr, nullptr, &si, &pi)) {
        printf("  [!] CreateProcess failed gle=%lu\n", GetLastError()); return false;
    }
    printf("  spawned pid=%lu (suspended)\n", pi.dwProcessId);

    // grab handle NOW, before anything can protect it
    if (!g_proc.attachPid(pi.dwProcessId, PROCESS_ALL_ACCESS)) {
        printf("  [!] OpenProcess(ALL_ACCESS) failed gle=%lu\n", GetLastError());
        TerminateProcess(pi.hProcess, 0); return false;
    }
    printf("  handle open — testing read while suspended...\n");

    // image base via PEB: NtQueryInformationProcess -> PebBaseAddress, PEB+0x10
    typedef LONG (NTAPI* NtQIP_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    auto NtQIP = (NtQIP_t)GetProcAddress(nt, "NtQueryInformationProcess");
    struct { PVOID r1; PVOID Peb; PVOID r2[11]; } pbi{};
    uintptr_t imgBase = 0;
    if (NtQIP && NtQIP(g_proc.handle(), 0, &pbi, sizeof(pbi), nullptr) == 0 && pbi.Peb) {
        imgBase = g_proc.readOr<uintptr_t>((uintptr_t)pbi.Peb + 0x10, 0);
    }
    printf("  image base = 0x%llx\n", (unsigned long long)imgBase);
    if (imgBase) {
        uint16_t mz = g_proc.readOr<uint16_t>(imgBase, 0);
        printf("  RPM test: MZ=0x%04x -> %s\n", mz, mz == 0x5A4D ? "READ OK (unprotected!)" : "FAIL (protected)");
    }

    ResumeThread(pi.hThread);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    printf("  resumed — waiting for GameAssembly.dll...\n");

    // poll for GameAssembly.dll
    for (int i = 0; i < 120; ++i) {
        std::this_thread::sleep_for(std::chrono::seconds(1));
        const Process::Module* ga = g_proc.findModule(L"GameAssembly.dll");
        if (ga) {
            printf("  GameAssembly base=0x%llx size=0x%zx\n",
                   (unsigned long long)ga->base, ga->size);
            g_ga = const_cast<Process::Module*>(ga);
            puts("  *** MEMORY READ WORKS — scout fully operational ***");
            return true;
        }
        if (!g_proc.stillAlive()) { puts("  [!] game exited"); return false; }
        if (i % 10 == 9) printf("  ... %ds\n", i + 1);
    }
    puts("  [!] GameAssembly.dll never appeared");
    return false;
}

// --------------------------------------------------------------------- main
static void usage() {
    puts(R"(
C4pt0r Scout — ROB RUN live capture (read-only)
commands:
  attach [exe]        attach (default "ROB RUN.exe")
  launch [path]       spawn ROB RUN.exe suspended, grab handle pre-protection
  modules             list modules
  klass <name>        resolve Il2CppClass* (known classes)
  find <name> [max]   scan heap for instances of class
  dump <addr> [n]     hex+qword dump (n qwords, default 16)
  str <addr>          read Il2CppString
  probe <addr> [n]    dump object fields w/ string+klass detect
  dict <addr> [max]   decode Dictionary<int,object>
  char <addr>         decode BattleCharacterModel (id/nick/role/dead/pos)
  players <addr> [n]  BattleEntitiesModel -> battle characters table
  bem <addr>          BattleEntitiesModel header + entity census
  views <addr> [n]    BattleEntitiesUpdater -> character views + head pos
  vpos <viewaddr>     single BattleCharacterEntityView -> head/spine pos
  map <addr> [depth] [max] [file]  crawl object graph -> JSONL asset dump
  chain <gameaddr>    Game->GameModel->BattleModel->BEM deterministic path
  watch <addr> [n] [ms]  live-refresh object fields
  cls <addr>          read klass name of object ptr
  regions             list scanned memory regions
  test                RPM sanity check (MZ header per module)
  quit
)");
}

int main() {
    SetConsoleTitleW(L"C4pt0r Scout — ROB RUN");
    usage();

    char line[512];
    while (true) {
        printf("scout> ");
        fflush(stdout);
        if (!fgets(line, sizeof(line), stdin)) break;
        char* cmd = strtok(line, " \t\r\n");
        if (!cmd) continue;
        char* a1 = strtok(nullptr, " \t\r\n");
        char* a2 = strtok(nullptr, " \t\r\n");
        char* a3 = strtok(nullptr, " \t\r\n");
        char* a4 = strtok(nullptr, " \t\r\n");

        std::string c = cmd;
        std::transform(c.begin(), c.end(), c.begin(), ::tolower);

        if (c == "quit" || c == "exit") break;
        else if (c == "help" || c == "?") usage();
        else if (c == "attach") {
            // exe name has a space + caps on this build: "ROB RUN.exe"
            const char* names[] = { a1 ? a1 : "ROB RUN.exe", "RobRun.exe", "ROB_RUN.exe" };
            bool ok = false;
            for (const char* n : names) {
                wchar_t wname[128]{};
                MultiByteToWideChar(CP_UTF8, 0, n, -1, wname, 128);
                if (g_proc.attach(wname)) {
                    printf("  attached '%s' pid=%lu\n", n, g_proc.pid());
                    ok = true;
                    break;
                }
            }
            if (ok) {
                g_ga = g_proc.findModule(L"GameAssembly.dll");
                if (g_ga) printf("  GameAssembly base=0x%llx size=0x%zx\n",
                                 (unsigned long long)g_ga->base, g_ga->size);
                else puts("  [!] GameAssembly.dll not found — check modules");
            } else puts("  [!] attach failed (run as admin? game running?)");
        }
        else if (c == "launch") { cmdLaunch(a1); }
        else if (c == "modules") { if (g_proc.isAttached()) cmdModules(); else puts("  [!] not attached"); }
        else if (c == "test") {
            // RPM sanity: read MZ header of each module
            for (auto& m : g_proc.modules()) {
                uint16_t mz = g_proc.readOr<uint16_t>(m.base, 0);
                printf("  %-40ls base=0x%llx read=%s (0x%04x)\n",
                       m.name.c_str(), (unsigned long long)m.base,
                       mz == 0x5A4D ? "OK" : "FAIL", mz);
            }
        }
        else if (c == "regions") {
            if (!g_proc.isAttached()) { puts("  [!] not attached"); continue; }
            for (auto& r : g_proc.committedRegions())
                printf("  0x%016llx +0x%08zx prot=0x%lx\n",
                       (unsigned long long)r.base, r.size, r.protect);
        }
        else if (c == "klass") { if (a1) cmdKlass(a1); else puts("  usage: klass <name>"); }
        else if (c == "find") {
            if (a1) cmdFind(a1, a2 ? atoi(a2) : 256);
            else puts("  usage: find <name> [max]");
        }
        else if (c == "dump" || c == "d") {
            if (a1) cmdDump(strtoull(a1, nullptr, 16), a2 ? atoi(a2) : 16);
            else puts("  usage: dump <hexaddr> [nqwords]");
        }
        else if (c == "str") {
            if (a1) cmdStr(strtoull(a1, nullptr, 16));
            else puts("  usage: str <hexaddr>");
        }
        else if (c == "probe" || c == "p") {
            if (a1) cmdProbe(strtoull(a1, nullptr, 16), a2 ? atoi(a2) : 24);
            else puts("  usage: probe <hexaddr> [nfields]");
        }
        else if (c == "dict") {
            if (a1) cmdDict(strtoull(a1, nullptr, 16), a2 ? atoi(a2) : 64);
            else puts("  usage: dict <hexaddr> [max]");
        }
        else if (c == "char") {
            if (a1) cmdCharFull(strtoull(a1, nullptr, 16));
            else puts("  usage: char <hexaddr>");
        }
        else if (c == "players" || c == "pl") {
            if (a1) cmdPlayers(strtoull(a1, nullptr, 16), a2 ? atoi(a2) : 64);
            else puts("  usage: players <BattleEntitiesModel addr> [max]");
        }
        else if (c == "bem") {
            if (a1) cmdBem(strtoull(a1, nullptr, 16));
            else puts("  usage: bem <hexaddr>");
        }
        else if (c == "views") {
            if (a1) cmdViews(strtoull(a1, nullptr, 16), a2 ? atoi(a2) : 64);
            else puts("  usage: views <BattleEntitiesUpdater addr> [max]");
        }
        else if (c == "vpos") {
            if (a1) cmdVpos(strtoull(a1, nullptr, 16));
            else puts("  usage: vpos <view addr>");
        }
        else if (c == "map") {
            if (!a1) { puts("  usage: map <rootaddr> [depth=4] [maxnodes=20000] [file]"); continue; }
            uintptr_t root = strtoull(a1, nullptr, 16);
            int depth = a2 ? atoi(a2) : 4;
            int maxn  = a3 ? atoi(a3) : 20000;
            cmdMap(root, depth, maxn, a4);
        }
        else if (c == "chain") {
            if (a1) cmdChain(strtoull(a1, nullptr, 16));
            else puts("  usage: chain <Game addr>");
        }
        else if (c == "watch" || c == "w") {
            if (a1) cmdWatch(strtoull(a1, nullptr, 16),
                             a2 ? atoi(a2) : 8, a3 ? atoi(a3) : 250);
            else puts("  usage: watch <hexaddr> [nfields] [ms]");
        }
        else if (c == "cls") {
            if (!a1) { puts("  usage: cls <hexaddr>"); continue; }
            uintptr_t klass = g_proc.readOr<uintptr_t>(strtoull(a1, nullptr, 16), 0);
            char nm[96]{};
            if (klassName(klass, nm, sizeof(nm))) printf("  %s\n", nm);
            else printf("  klass=0x%llx (name unreadable)\n", (unsigned long long)klass);
        }
        else printf("  unknown command '%s' — help\n", cmd);
    }
    return 0;
}
