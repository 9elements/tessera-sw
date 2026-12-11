#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# OpenSC pkcs11-tool smokes for the nightly workflow, judged by the tool's
# exit status and its output (grep).
#
#   pkcs11_tool.sh threads <module.so>   three threads initialise the library
#                                        and read the token concurrently
#   pkcs11_tool.sh import <module.so>    a plaintext AES key written with
#                                        --write-object must be refused
#   pkcs11_tool.sh fork <module.so>      a child forked after C_Initialize
#                                        initialises the library again
#
# TSRA_PKCS11_TEST_PIN overrides the simulator PIN 1234.
# TSRA_PKCS11_RESILIENCY_DIR, the device's recovery directory, must be set.
set -euo pipefail

CHECK="${1:?usage: $0 threads|import|fork <module.so>}"
MOD="${2:?usage: $0 threads|import|fork <module.so>}"
PIN="${TSRA_PKCS11_TEST_PIN:-1234}"
# The module's recovery directory belongs to the device under test; the
# simulator scripts set it, and the default under /var/lib is never a test's.
: "${TSRA_PKCS11_RESILIENCY_DIR:?set TSRA_PKCS11_RESILIENCY_DIR to the recovery directory of the device under test}"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

case "$CHECK" in
    threads)
        # IL: C_Initialize with CKF_OS_LOCKING_OK, IN: without; GI, SL, T0:
        # C_GetInfo, C_GetSlotList, C_GetTokenInfo on slot index 0.
        rc=0
        pkcs11-tool --module "$MOD" --test-threads ILGISLT0 --test-threads ILGISLT0 \
            --test-threads INGISLT0 --show-info > "$WORK/out" 2>&1 || rc=$?
        cat "$WORK/out"
        ok="$(grep -c '^Test thread [0-9]* returning rv:CKR_OK$' "$WORK/out" || true)"
        if [ "$rc" -ne 0 ] || [ "$ok" -ne 3 ]; then
            echo "pkcs11_tool threads: exit status $rc, $ok of 3 threads returned CKR_OK" >&2
            exit 1
        fi
        ;;
    import)
        # The refused C_CreateObject makes the tool stop with a failure status.
        head -c 32 /dev/urandom > "$WORK/aes.key"
        rc=0
        pkcs11-tool --module "$MOD" --login --pin "$PIN" --write-object "$WORK/aes.key" \
            --type secrkey --key-type AES:32 --label import-refusal > "$WORK/out" 2>&1 || rc=$?
        cat "$WORK/out"
        if [ "$rc" -eq 0 ] || grep -q 'Created secret key' "$WORK/out" ||
            ! grep -q CKR_TEMPLATE_INCONSISTENT "$WORK/out"; then
            echo "pkcs11_tool import: a plaintext key import was not refused (exit status $rc)" >&2
            exit 1
        fi
        ;;
    fork)
        # The child prints the banner, calls C_Initialize and exits; a failed
        # child makes the tool print an error line and stop. --show-info runs
        # in the parent only after a child that succeeded, so its version line
        # shows the parent went on.
        rc=0
        pkcs11-tool --module "$MOD" --test-fork --show-info > "$WORK/out" 2>&1 || rc=$?
        cat "$WORK/out"
        if [ "$rc" -ne 0 ] ||
            ! grep -q '^\*\*\* Calling C_Initialize in forked child process \*\*\*$' "$WORK/out" ||
            ! grep -q '^Cryptoki version ' "$WORK/out" || grep -q '^error:' "$WORK/out"; then
            echo "pkcs11_tool fork: C_Initialize in the forked child failed (exit status $rc)" >&2
            exit 1
        fi
        ;;
    *)
        echo "usage: $0 threads|import|fork <module.so>" >&2
        exit 2
        ;;
esac
echo "pkcs11_tool $CHECK: OK"
