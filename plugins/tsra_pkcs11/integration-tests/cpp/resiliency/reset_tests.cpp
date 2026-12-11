// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

/// @file reset_tests.cpp
///
/// A reset of the partition, what a live migration or a firmware recovery
/// does to the device, is invisible to PKCS#11 callers: the SDK restores the
/// partition with the material C_Login stored (material_tests.cpp), in the
/// process whose call meets the reset or in the next one that logs in, and
/// the token keys work on, giving the same ciphertext. One order is a known
/// limit: when a process that was not logged in provisions the reset
/// partition first, the SDK does not advance its restore epoch, and the
/// processes logged in before must log in again. A login after a reset
/// without the stored masked owner backup key is refused and leaves no new
/// endorsement key behind. The reset comes
/// from utils/reset.hpp. Each case runs on a simulator of its own
/// (utils/private_device.hpp), so neither the reset nor the material touches
/// the device the rest of the suite shares; the work runs as reset_child.* in
/// processes of their own.

#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <gtest/gtest.h>
#include <string>
#include <vector>

#include "tsra_pkcs11_resiliency.h"
#include "utils/aes_helpers.hpp"
#include "utils/deadline.hpp"
#include "utils/module.hpp"
#include "utils/private_device.hpp"
#include "utils/reset.hpp"
#include "utils/subprocess.hpp"

namespace
{

/// A recovery that fails has gone through the SDK's retries: five backoffs
/// from 400 ms (api/lib/src/resiliency.rs), so well over this, with no upper
/// bound asserted.
constexpr auto kRetriesAtLeast = std::chrono::seconds(5);

/// A child that waits out the SDK's retries: about 13 s come on top of the
/// work the hang guard bounds, so it gets twice that.
constexpr auto kRecoveryDeadline = 2 * kHangDeadline;

/// C_Login as CKU_USER with the test PIN and its last byte changed.
CK_RV login_wrong_pin(CK_SESSION_HANDLE s)
{
    std::string pin = Pkcs11Module::pin();
    pin.back() ^= 1;
    return p11()->C_Login(
        s,
        CKU_USER,
        reinterpret_cast<CK_UTF8CHAR_PTR>(pin.data()),
        static_cast<CK_ULONG>(pin.size())
    );
}

} // namespace

class reset : public ::testing::Test
{
};

class reset_child : public PublicSession
{
};

TEST_F(reset_child, makes_the_shared_key)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_));
    std::string c;
    ASSERT_NO_FATAL_FAILURE(make_shared_key(s_, c));
    SubprocessModule::report("c", c);
}

TEST_F(reset_child, logs_in_and_encrypts)
{
    SUBPROCESS_ONLY();
    CK_RV rv = login_user(s_);
    SubprocessModule::report("login", std::to_string(rv));
    ASSERT_CKR_OK(rv);
    std::string c;
    ASSERT_NO_FATAL_FAILURE(shared_key_ciphertext(s_, c));
    SubprocessModule::report("c", c);
}

TEST_F(reset_child, resets_the_partition)
{
    SUBPROCESS_ONLY();
    ASSERT_NO_FATAL_FAILURE(reset_partition());
}

TEST_F(reset, a_new_process_logs_in_after_a_reset)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    std::string c0 = dev.run("reset_child.makes_the_shared_key").values["c"];
    ASSERT_FALSE(c0.empty());
    dev.run("reset_child.resets_the_partition");

    SubprocessModule::Result after = dev.run("reset_child.logs_in_and_encrypts");
    EXPECT_EQ(std::to_string(CKR_OK), after.values["login"])
        << "the login restores the reset partition with the stored material";
    EXPECT_EQ(c0, after.values["c"]) << "the token key is the same key after the reset";
}

TEST_F(reset_child, restores_and_a_new_process_follows)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_));
    std::string c0;
    ASSERT_NO_FATAL_FAILURE(make_shared_key(s_, c0));
    const char *dir = std::getenv("TSRA_PKCS11_RESILIENCY_DIR");
    ASSERT_NE(nullptr, dir);
    uint64_t before = stored_epoch(dir);

    ASSERT_NO_FATAL_FAILURE(reset_partition());
    std::string c1;
    ASSERT_NO_FATAL_FAILURE(shared_key_ciphertext(s_, c1))
        << "this process's next call restores the partition";
    EXPECT_EQ(c0, c1);
    EXPECT_GT(stored_epoch(dir), before) << "the SDK's restore advanced the stored epoch";

    SubprocessModule::Result other = SubprocessModule::run("reset_child.logs_in_and_encrypts", {});
    EXPECT_EQ(0, other.exit_code) << "a new process logs in on the restored partition";
    EXPECT_EQ(c0, other.values["c"]) << "and uses the token key";
    std::string c2;
    ASSERT_NO_FATAL_FAILURE(shared_key_ciphertext(s_, c2)) << "this process works on";
    EXPECT_EQ(c0, c2);
}

TEST_F(reset, the_logged_in_process_restores_and_a_new_one_follows)
{
    RUN_ON_PRIVATE_DEVICE("reset_child.restores_and_a_new_process_follows");
}

TEST_F(reset_child, loses_its_login_when_a_new_process_provisions_first)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_));
    std::string c0;
    ASSERT_NO_FATAL_FAILURE(make_shared_key(s_, c0));
    CK_OBJECT_HANDLE key = CK_INVALID_HANDLE;
    ASSERT_NO_FATAL_FAILURE(find_shared_key(s_, key));

    ASSERT_NO_FATAL_FAILURE(reset_partition());
    SubprocessModule::Result other = SubprocessModule::run("reset_child.logs_in_and_encrypts", {});
    ASSERT_EQ(0, other.exit_code) << "a new process's first login provisions the partition again";
    EXPECT_EQ(c0, other.values["c"]);

    // A limit, pinned until the SDK advances its restore epoch for a
    // provisioning through tsra_part_init: this process's device session
    // belongs to the earlier provisioning, the SDK does not reopen it, and its
    // renegotiation fails for good (-29).
    auto start = std::chrono::steady_clock::now();
    CK_BYTE iv[kAesBlock] = { 0 };
    CK_MECHANISM cbc = { CKM_AES_CBC, iv, sizeof(iv) };
    EXPECT_CKR(CKR_USER_NOT_LOGGED_IN, p11()->C_EncryptInit(s_, &cbc, key))
        << "the device session of the earlier provisioning is gone";
    EXPECT_GE(std::chrono::steady_clock::now() - start, kRetriesAtLeast)
        << "after the SDK's retries";

    ASSERT_CKR_OK(p11()->C_Logout(s_));
    ASSERT_CKR_OK(login_user(s_)) << "a new login opens a device session of its own";
    std::string c1;
    ASSERT_NO_FATAL_FAILURE(shared_key_ciphertext(s_, c1));
    EXPECT_EQ(c0, c1) << "with the same token key";
}

TEST_F(reset, older_logins_end_when_a_new_process_provisions_first_today)
{
    RUN_ON_PRIVATE_DEVICE(
        "reset_child.loses_its_login_when_a_new_process_provisions_first",
        {},
        kRecoveryDeadline
    );
}

TEST_F(reset_child, a_refused_pin_is_not_kept_for_the_restore)
{
    SUBPROCESS_ONLY();
    ASSERT_CKR_OK(login_user(s_)) << "provisions the partition with the test PIN";
    std::string c0;
    ASSERT_NO_FATAL_FAILURE(make_shared_key(s_, c0));
    ASSERT_CKR_OK(p11()->C_Logout(s_));
    ASSERT_CKR(CKR_FUNCTION_FAILED, login_wrong_pin(s_)) << "a wrong PIN on a live partition";

    ASSERT_NO_FATAL_FAILURE(reset_partition());
    EXPECT_CKR_OK(login_user(s_)
    ) << "the restore inside this login uses the PIN of the last successful login";
    std::string c1;
    ASSERT_NO_FATAL_FAILURE(shared_key_ciphertext(s_, c1));
    EXPECT_EQ(c0, c1);
    ASSERT_CKR_OK(p11()->C_Logout(s_));
    EXPECT_CKR(CKR_FUNCTION_FAILED, login_wrong_pin(s_)) << "the wrong PIN is still wrong";
}

TEST_F(reset, a_refused_pin_is_not_kept_for_the_restore)
{
    RUN_ON_PRIVATE_DEVICE("reset_child.a_refused_pin_is_not_kept_for_the_restore");
}

TEST_F(reset_child, logs_in)
{
    SUBPROCESS_ONLY();
    SubprocessModule::report("login", std::to_string(login_user(s_)));
}

TEST_F(reset, the_first_login_after_a_reset_sets_the_credential)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    std::string c0 = dev.run("reset_child.makes_the_shared_key").values["c"];
    ASSERT_FALSE(c0.empty());
    dev.run("reset_child.resets_the_partition");

    // A documented risk, not a wish: the partition has no credential after a
    // reset, and the stored material brings the old keys back to whichever
    // login provisions it first.
    std::string other = Pkcs11Module::pin();
    other.back() ^= 1;
    const std::vector<std::string> other_pin = { "TSRA_PKCS11_TEST_PIN=" + other };
    SubprocessModule::Result first = dev.run("reset_child.logs_in_and_encrypts", other_pin);
    EXPECT_EQ(std::to_string(CKR_OK), first.values["login"]) << "another PIN provisions it";
    EXPECT_EQ(c0, first.values["c"]) << "and gets the old token key";
    EXPECT_EQ(std::to_string(CKR_FUNCTION_FAILED), dev.run("reset_child.logs_in").values["login"])
        << "the PIN of before the reset is now the wrong one";
}

TEST_F(reset, a_login_after_a_reset_without_the_masked_key_is_function_failed)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    std::string c0 = dev.run("reset_child.makes_the_shared_key").values["c"];
    ASSERT_FALSE(c0.empty());
    dev.run("reset_child.resets_the_partition");

    const std::string &dir = dev.resiliency_dir();
    std::vector<unsigned char> mobk = read_file(dir, TSRA_PKCS11_RES_MOBK);
    ASSERT_FALSE(mobk.empty());
    ASSERT_TRUE(std::filesystem::remove(dir + "/" + TSRA_PKCS11_RES_MOBK));
    EXPECT_EQ(std::to_string(CKR_FUNCTION_FAILED), dev.run("reset_child.logs_in").values["login"])
        << "the device keeps the owner backup key over a reset, so only the masked one restores";
    EXPECT_TRUE(read_file(dir, TSRA_PKCS11_RES_MOBK).empty()) << "the refused login wrote none";

    ASSERT_TRUE(write_file(dir, TSRA_PKCS11_RES_MOBK, mobk));
    SubprocessModule::Result after = dev.run("reset_child.logs_in_and_encrypts");
    EXPECT_EQ(std::to_string(CKR_OK), after.values["login"])
        << "with the file back the login restores the partition";
    EXPECT_EQ(c0, after.values["c"]) << "and the token key is the same key";
}

TEST_F(reset, a_login_after_a_reset_with_an_emptied_dir_is_function_failed_and_leaves_no_key)
{
    NEEDS_PRIVATE_DEVICE();
    PrivateDevice dev;
    ASSERT_TRUE(dev.ok()) << "could not start " << PrivateSimulator::server_bin();
    std::string c0 = dev.run("reset_child.makes_the_shared_key").values["c"];
    ASSERT_FALSE(c0.empty());
    dev.run("reset_child.resets_the_partition");

    // Every file goes into a subdirectory, which the simulator's cleanup
    // removes with the directory: the module and the SDK use fixed names only.
    const std::filesystem::path dir = dev.resiliency_dir();
    const std::filesystem::path aside = dir / "aside";
    ASSERT_TRUE(std::filesystem::create_directory(aside));
    std::vector<std::filesystem::path> names;
    for (const std::filesystem::directory_entry &e : std::filesystem::directory_iterator(dir))
    {
        if (e.path() != aside)
        {
            names.push_back(e.path().filename());
        }
    }
    for (const std::filesystem::path &n : names)
    {
        std::filesystem::rename(dir / n, aside / n);
    }
    ASSERT_TRUE(std::filesystem::exists(aside / TSRA_PKCS11_RES_MOBK));
    ASSERT_TRUE(std::filesystem::exists(aside / TSRA_PKCS11_RES_POTA_PRIV));

    EXPECT_EQ(std::to_string(CKR_FUNCTION_FAILED), dev.run("reset_child.logs_in").values["login"])
        << "the device keeps the owner backup key over a reset, so only the masked one restores";
    EXPECT_FALSE(std::filesystem::exists(dir / TSRA_PKCS11_RES_POTA_PRIV))
        << "the refused login leaves no new endorsement key, which would sign a later restore";
    EXPECT_FALSE(std::filesystem::exists(dir / TSRA_PKCS11_RES_POTA_PUB));
    EXPECT_FALSE(std::filesystem::exists(dir / TSRA_PKCS11_RES_MOBK));

    for (const std::filesystem::path &n : names)
    {
        std::filesystem::rename(aside / n, dir / n);
    }
    SubprocessModule::Result after = dev.run("reset_child.logs_in_and_encrypts");
    EXPECT_EQ(std::to_string(CKR_OK), after.values["login"])
        << "with the directory back the login restores the partition";
    EXPECT_EQ(c0, after.values["c"]) << "and the token key is the same key";
}
