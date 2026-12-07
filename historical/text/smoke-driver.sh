#!/usr/bin/env bash
set -euo pipefail
cd /mnt/d/Android18-GSI/port-air1
base="/tmp/air1-gki-smoke"
out="$base/prepared"
mkdir -p "$out" "$PWD/smoke-results"
archive="$PWD/smoke-gki/bazel-out/k8-fastbuild/bin/common/kernel_aarch64_modules_prepare/modules_prepare_outdir.tar.gz"
tar -xzf "$PWD/gki-prebuilt/kernel_aarch64_ddk_headers_archive.tar.gz" -C "$base"
tar -xzf "$archive" -C "$out" --wildcards './include/generated/*' './arch/arm64/include/generated/*'
h="$base/common"
m="$PWD/mindone-kernel/mindone/modules"
compiler=clang
"$compiler" --version | head -n 1
resource="$("$compiler" -print-resource-dir)"
flags=(
 --target=aarch64-linux-gnu -D__KERNEL__ -DMODULE '-DKBUILD_MODNAME="mtk_pmic_keys"' '-DKBUILD_BASENAME="mtk_pmic_keys"'
 -nostdinc -isystem "$resource/include"
 -I"$h/arch/arm64/include" -I"$out/arch/arm64/include/generated"
 -I"$h/include" -I"$out/include"
 -I"$h/arch/arm64/include/uapi" -I"$out/arch/arm64/include/generated/uapi"
 -I"$h/include/uapi" -I"$out/include/generated/uapi"
 -I"$m/include" -I"$m/mtk_pmic_keys"
 -include "$h/include/linux/kconfig.h" -include "$h/include/linux/compiler_types.h"
 -std=gnu11 -O2 -mgeneral-regs-only -fno-pic -fno-pie -ffreestanding
 -fno-strict-aliasing -Wno-unused-command-line-argument -fno-common
)
# Compile to a relocatable object only, not a kernel module for flashing.
"$compiler" "${flags[@]}" -c "$m/mtk_pmic_keys/mtk_pmic_keys.c" -o "$PWD/smoke-results/mtk_pmic_keys.o"
llvm-readelf -h "$PWD/smoke-results/mtk_pmic_keys.o"
llvm-nm --undefined-only "$PWD/smoke-results/mtk_pmic_keys.o" > "$PWD/smoke-results/mtk_pmic_keys-undefined.txt"
