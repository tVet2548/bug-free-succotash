#pragma once
#ifdef IOSVM_SEP_OPENSSL
#include "virtual_system_bag.h"
#include "restore_volume.h"

namespace iosvm::bag_volume {
// Offline initialization of the exact, single-leaf HFS+ seed only.
// Never modify the catalog of an existing or mounted volume.
constexpr off_t catalog = 14346 * 4096;
constexpr uint32_t block = 25610;
constexpr size_t node = 8192;

inline uint32_t get(const uint8_t* p, unsigned n = 4) {
    uint32_t x = 0;
    while (n--) x = (x << 8) | *p++;
    return x;
}
inline void put(uint8_t* p, uint32_t x, unsigned n = 4) {
    while (n) { p[--n] = static_cast<uint8_t>(x); x >>= 8; }
}
inline size_t name(uint8_t* p, const char* text) {
    const size_t n = strlen(text);
    put(p, n, 2);
    for (size_t i = 0; i < n; ++i) put(p+2+2*i, text[i], 2);
    return 2+2*n;
}

inline bool install(int fd, const VirtualSystemBag::Plist& plist) {
    uint8_t leaf[node]{};
    if (pread(fd, leaf, node, catalog+node) != node || get(leaf+10,2) != 6 ||
        get(leaf+node-10,2) != 710 || get(leaf+node-14,2) != 800) return false;
    // Insert folder 18 before the journal thread records (IDs 16,17).
    // File 19 and its parent thread follow those records.
    memmove(leaf+820, leaf+710, 90);
    memset(leaf+710, 0, 110);
    put(leaf+34, 3); // root valence
    put(leaf+10, 10, 2);
    auto offset = [&](size_t i, size_t value) { put(leaf+node-2*(i+1), value, 2); };
    auto entry = [&](size_t pos, uint32_t parent, const char* text, uint32_t id, bool file) {
        auto* k = leaf+pos;
        put(k+2, parent);
        size_t key = 6+name(k+6, text);
        put(k, key-2, 2);
        auto* r = k+key;
        put(r, file ? 2 : 1, 2);
        if (file) put(r+2, 2, 2);
        else put(r+4, 1);
        put(r+8, id);
        memcpy(r+12, leaf+42, 8);
        put(r+42, file ? 0100600 : 0040700, 2);
        if (file) {
            put(r+44, 1);
            put(r+92, plist.size());
            put(r+100, 1);
            put(r+104, block);
            put(r+108, 1);
        }
    };
    auto thread = [&](size_t pos, uint32_t id, uint32_t parent, const char* text, bool file) {
        auto* k = leaf+pos;
        put(k, 6, 2);
        put(k+2, id);
        put(k+8, file ? 4 : 3, 2);
        put(k+12, parent);
        return pos+16+name(k+16, text);
    };
    entry(710, 2, "keybags", 18, false);
    offset(5, 820);
    offset(6, 854);
    offset(7, 910);
    size_t pos = thread(910, 18, 2, "keybags", false);
    offset(8, pos);
    entry(pos, 18, "systembag.kb", 19, true);
    pos += 8+2*strlen("systembag.kb")+248;
    offset(9, pos);
    offset(10, thread(pos, 19, 18, "systembag.kb", true));

    for (off_t at : {off_t(1024), off_t(RestoreVolume::size-1024)}) {
        uint8_t h[512];
        if (pread(fd,h,sizeof(h),at) != sizeof(h) || get(h) != 0x482b0004 ||
            get(h+52) != block || get(h+64) != 18 || get(h+288) != 14346) return false;
        put(h+32,3);
        put(h+36,1);
        put(h+48,get(h+48)-1);
        put(h+52,block+1);
        put(h+64,20);
        if (pwrite(fd,h,sizeof(h),at) != sizeof(h)) return false;
    }
    uint8_t bit = 0;
    const off_t map = 4096+block/8;
    if (pread(fd,&bit,1,map) != 1 || bit != 0) return false;
    bit = 0x80 >> (block%8);
    uint8_t count[4];
    put(count,10);
    return pwrite(fd,&bit,1,map) == 1 && pwrite(fd,count,4,catalog+20) == 4 &&
           pwrite(fd,leaf,node,catalog+node) == node &&
           pwrite(fd,plist.data(),plist.size(),block*4096) == ssize_t(plist.size());
}
// Resolve the file record again on cold boot. Fail closed if a catalog
// split, relocation or replacement makes the seed layout unrecognizable.
inline bool reload(int fd, VirtualSystemBag& bag, const VirtualSepKey& key) {
    uint8_t leaf[node];
    if (pread(fd, leaf, node, catalog+node) != node || leaf[8] != 0xff) return false;
    const unsigned count = get(leaf+10,2);
    if (count >= node/2) return false;
    uint8_t target[32]{};
    put(target,30,2);
    put(target+2,18);
    name(target+6,"systembag.kb");
    for (unsigned i=0; i<count; ++i) {
        unsigned pos = get(leaf+node-2*(i+1),2);
        if (pos > node-280 || memcmp(leaf+pos,target,sizeof(target))) continue;
        auto* record = leaf+pos+32;
        VirtualSystemBag::Plist plist{};
        if (get(record,2)!=2 || get(record+8)!=19 || get(record+88)!=0 ||
            get(record+92)!=plist.size() || get(record+104)!=block ||
            get(record+108)!=1) return false;
        return pread(fd,plist.data(),plist.size(),block*4096)==ssize_t(plist.size()) &&
               bag.restore(key,plist);
    }
    return false;
}
} // namespace iosvm::bag_volume
#endif
