#!/usr/bin/env bash
# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.
#
# OpenSC pkcs11-tool against the module, judged by the tool's exit status and
# its output (grep): the pkcs11-tool commands the README gives users behave
# as its Deviations section says.
#
#   pkcs11_tool.sh <module.so>              on the device the environment
#                                           names: an AES key with --sensitive
#                                           --private and an EC key pair with
#                                           --usage-sign are generated; an EC
#                                           key pair without a usage and a
#                                           plaintext AES key written with
#                                           --write-object are refused with
#                                           CKR_TEMPLATE_INCONSISTENT
#   pkcs11_tool.sh --no-device <module.so>  the module built without a device
#                                           loads and shows its placeholder
#                                           token
#
# The keys go to a fresh file store. TSRA_PKCS11_TEST_PIN overrides the
# simulator PIN 1234. TSRA_PKCS11_RESILIENCY_DIR, the device's recovery
# directory, must be set, except with --no-device.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NO_DEVICE=0
if [ "${1:-}" = --no-device ]; then
    NO_DEVICE=1
    shift
fi
MOD="${1:?usage: $0 [--no-device] <module.so>}"
# A module without a device has no recovery directory to guard.
[ "$NO_DEVICE" -eq 0 ] || TSRA_PKCS11_RESILIENCY_DIR="${TSRA_PKCS11_RESILIENCY_DIR:-unused}"
NAME=pkcs11_tool
# shellcheck source=SCRIPTDIR/lib.sh
source "$HERE/lib.sh"
MOD="$(module_path "$MOD")"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT

if [ "$NO_DEVICE" -eq 1 ]; then
    echo "== the module without a device loads =="
    pkcs11-tool --module "$MOD" --show-info --list-slots > "$WORK/out" 2>&1 ||
        { cat "$WORK/out"; fail "pkcs11-tool cannot load the module"; }
    cat "$WORK/out"
    grep -q 'token label *: TSRA (no device)' "$WORK/out" || fail "no placeholder token"
    echo "pkcs11_tool --no-device: OK"
    exit 0
fi

export TSRA_PKCS11_PERSIST=1
export TSRA_PKCS11_STORE_DIR="$WORK/store" # not pre-created: the module creates it

# p11 <log> <args...>: pkcs11-tool, logged in, its output in WORK/<log> and
# shown; the tool's exit status is the function's.
p11()
{
    local log="$WORK/$1" status=0
    shift
    pkcs11-tool --module "$MOD" --login --pin "$PIN" "$@" > "$log" 2>&1 || status=$?
    cat "$log"
    return "$status"
}

# --sensitive and --private are required: the module refuses non-sensitive
# HSM keys and public token keys.
echo "== AES key: --keygen --sensitive --private =="
p11 aes.log --keygen --key-type aes:32 --sensitive --private --label tool-aes ||
    fail "the AES key was not generated"

# A private EC key signs or derives, never both: a named usage works, the
# tool's default (both) is refused.
echo "== EC key pair: --keypairgen --usage-sign, and without a usage =="
p11 ec.log --keypairgen --key-type EC:prime256v1 --usage-sign --label tool-ec ||
    fail "the EC key pair was not generated"
if p11 ec-both.log --keypairgen --key-type EC:prime256v1 --label tool-ec-both ||
    ! grep -q CKR_TEMPLATE_INCONSISTENT "$WORK/ec-both.log"; then
    fail "an EC key pair that signs and derives was not refused"
fi

# Keys enter the token only by generation, unwrap and derivation.
echo "== plaintext key import: --write-object --type secrkey =="
head -c 32 /dev/urandom > "$WORK/aes.key"
if p11 import.log --write-object "$WORK/aes.key" --type secrkey --key-type AES:32 \
    --label tool-import || grep -q 'Created secret key' "$WORK/import.log" ||
    ! grep -q CKR_TEMPLATE_INCONSISTENT "$WORK/import.log"; then
    fail "a plaintext key import was not refused"
fi

echo "pkcs11_tool: OK"
