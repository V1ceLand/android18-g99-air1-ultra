# Источники и закреплённые версии

## Android

- [Официальные Android 18 GSI release notes](https://developer.android.com/about/versions/18/gsi-release-notes), состояние страницы проверялось 7 декабря 2026. AOSP без GMS, DP21.261120.006, build 17058340, November 2026 security patch.
- Архив `aosp_arm64-exp-DP21.261120.006-17058340-99bc845a.zip`, 1 175 761 602 байта, SHA256 `99bc845a703ec20671bf2281b60d9b7197eb87d30f045ea7312cb2fc7c069ff1`.
- Исходный raw system: 2 105 049 088 байт, ext4 filesystem 2 071 744 512 байт, feature shared_blocks.
- [AOSP Connectivity](https://android.googlesource.com/platform/packages/modules/Connectivity/), BpfHandler ветка `android17-qpr2-release`; локальный снимок `references/BpfHandler-android17-qpr2-release.cpp`. Снимок main и исторический NetBpfLoad служили для анализа, их нельзя автоматически считать точным исходником каждого байта Google prebuilt.
- [avbtool](https://android.googlesource.com/platform/external/avb/), [mkbootimg](https://android.googlesource.com/platform/system/tools/mkbootimg/), [gsid](https://android.googlesource.com/platform/system/gsid/), [liblp](https://android.googlesource.com/platform/system/core/+/refs/heads/main/fs_mgr/liblp/). Использованные снимки и их хеши есть в export manifest.

## Ядра и драйверы

- [Android common kernel](https://android.googlesource.com/kernel/common/). Рабочий GKI 5.10.269, commit prefix `ca85c2b73fa0`, build `16967604`, Android12-9. Его `vmlinux.symvers` опубликован в provenance. Исходный commit: [ca85c2b73fa0](https://android.googlesource.com/kernel/common/+/ca85c2b73fa0).
- Кандидат 6.18.32: ACK tag `android17-6.18-2026-09_r15`, commit `3bdb5dacc0fd9ce8cdb5f6c4fde0941d36e8bd74`, build `16990439`, target `kernel_aarch64`. Image.gz SHA256 `5dc509bd3300322a1bb25e1022010b43cb360531470e183e97f0b9f91e42bbb8`; system_dlkm archive `f09384ddf35f7704e0c582656dda56acc00c90745cd3c577179070e486d10a30`.
- [Mindone MTK kernel sources](https://github.com/iasnezhkov/android_kernel_ikko_mindone/tree/6ee3678f8bcb0f2d789891b08b66715d830eef50), commit `6ee3678f8bcb0f2d789891b08b66715d830eef50`. Использован `mindone/modules/mtk_pmic_keys/mtk_pmic_keys.c`; полный upstream checkout не изменялся. Нужен весь исходный checkout и соответствующая среда, один C-файл не является полным исходным комплектом ядра.

## Magisk и основная система

- [Magisk v31.1](https://github.com/topjohnwu/Magisk/tree/v31.1), APK SHA256 `89cefac0a318afa39fb3880c45c87b036c05bc1ebf02a7a715b7f8d7c26ac6e7`.
- [Официальная инструкция Magisk](https://topjohnwu.github.io/Magisk/install.html): boot патчился на том же устройстве. Полный исходный код указанной версии доступен по ссылке выше.
- Основная Evolution X: `EvolutionX-16.0-20260530--11.7-Unofficial`.
- [Evolution X GSI 12.4](https://github.com/Doze-off/EvoX_treble/releases/tag/2026-12-01) был скачан после эксперимента, но не установлен. Это отдельная отменённая задача.

Полные SHA256 каждого включённого исходника и бинарника находятся в `metadata/export-manifest.json`. Исторические downloaded trees и candidate reports оставлены для проверки происхождения. Неподтверждённое соответствие исходников бинарнику не объявляется доказанным.
