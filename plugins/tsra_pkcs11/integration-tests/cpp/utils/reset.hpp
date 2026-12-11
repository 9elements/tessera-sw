// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#pragma once

/// reset_partition(): the device reset a live migration or a firmware
/// recovery causes, made through the SDK the module already loaded. The test
/// binary does not link the SDK: the module pulls in libtsra_api_native.so,
/// and dlopen with RTLD_NOLOAD finds that copy, as the OpenSSL provider's
/// resiliency suite does. The reset runs on a partition handle of its own, so
/// the module's handle, device session and keys go stale exactly as they
/// would under a real reset. Linux only; tsra_char is UTF-8 there.

#include <cstdint>
#include <dlfcn.h>
#include <gtest/gtest.h>
#include <string>
#include <vector>

namespace reset_detail
{

using handle = uint32_t;
using status = int32_t;

constexpr status kOk = 0;
constexpr status kBufferTooSmall = -4;

/// The layouts of tsra_api_rev, tsra_str and tsra_part_info in tsra.h.
struct api_rev
{
    uint32_t major;
    uint32_t minor;
};
struct str
{
    uint8_t *ptr;
    uint32_t len;
};
struct part_info
{
    str path;
    api_rev min;
    api_rev max;
};

/// The device API revision the module opens partitions at
/// (src/tsra_pkcs11_hsm.c).
constexpr api_rev kApiRev = { 1, 0 };

} // namespace reset_detail

/// Reset partition 0 of the device the module talks to. Fails the test when
/// the SDK is not loaded, a symbol is missing or a call fails; call it as
/// ASSERT_NO_FATAL_FAILURE(reset_partition()).
inline void reset_partition()
{
    using namespace reset_detail;
    void *lib = dlopen("libtsra_api_native.so", RTLD_NOW | RTLD_NOLOAD);
    ASSERT_NE(nullptr, lib) << "the module has not loaded the SDK: " << dlerror();
    auto sym = [lib](const char *name) { return dlsym(lib, name); };
    auto get_list = reinterpret_cast<status (*)(handle *)>(sym("tsra_part_get_list"));
    auto free_list = reinterpret_cast<status (*)(handle)>(sym("tsra_part_free_list"));
    auto get_info =
        reinterpret_cast<status (*)(handle, uint32_t, part_info *)>(sym("tsra_part_get_info"));
    auto open = reinterpret_cast<status (*)(const str *, handle *, api_rev)>(sym("tsra_part_open"));
    auto reset = reinterpret_cast<status (*)(handle)>(sym("tsra_part_reset"));
    auto close = reinterpret_cast<status (*)(handle)>(sym("tsra_part_close"));
    dlclose(lib); /* the module keeps its own reference */
    ASSERT_TRUE(
        (get_list != nullptr) && (free_list != nullptr) && (get_info != nullptr) &&
        (open != nullptr) && (reset != nullptr) && (close != nullptr)
    ) << "an SDK partition function is missing";

    handle list = 0;
    ASSERT_EQ(kOk, get_list(&list));
    part_info info = {};
    status st = get_info(list, 0, &info); /* sizing: the path length */
    std::vector<uint8_t> path(info.path.len, 0);
    info.path.ptr = path.data();
    if (st == kBufferTooSmall)
    {
        st = get_info(list, 0, &info);
    }
    (void)free_list(list); /* the list is not needed past here either way */
    ASSERT_EQ(kOk, st) << "tsra_part_get_info";
    ASSERT_FALSE(path.empty());

    handle part = 0;
    ASSERT_EQ(kOk, open(&info.path, &part, kApiRev)) << "tsra_part_open";
    status reset_st = reset(part);
    status close_st = close(part);
    ASSERT_EQ(kOk, reset_st) << "tsra_part_reset";
    ASSERT_EQ(kOk, close_st) << "tsra_part_close";
}
