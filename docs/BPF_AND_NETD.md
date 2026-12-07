# BPF и netd

Адреса ниже относятся только к извлечённым бинарникам DP21.261120.006 / build 17058340. Для других сборок сначала проверяйте ELF, инструкции и хеши. Скрипты используют проверки исходных байтов; простая запись по тем же смещениям в другой файл неприемлема.

## netbpfload

Две AArch64-инструкции сравнения по VA `0x92a8`, `0x92d0` изменены с порогов `0x50e` и `0x600` на `0x509`. Существующий переход HI в результате допускает ядро от 5.10. Это изменение политики допуска, а не добавление отсутствующих возможностей ядра.

Bind mount в APEX отклонялся SELinux. Рабочий вариант запускается отдельной службой `air1_bpfloader`, бинарник `/system/bin/netbpfload-air1`, `LD_LIBRARY_PATH=/apex/com.android.tethering/lib64`. Capabilities CHOWN/SYS_ADMIN/NET_ADMIN/SYSLOG и лимит memlock 1 GiB взяты из исходной службы. Смотрите сохранённый rc и подготовительный скрипт.

По VA `0xc95c` смещение ADD изменено `0x48a -> 0x1ff`, ADRP с базой `0x2000` сохранён. Вместо `/proc/self/exe` (`0x248a`) stat получает уже существующую строку `/apex/com.android.tethering/etc/bpf/mainline/offload.o` (`0x21ff`). Проверка st_dev не удалена: сравниваются файлы внутри одного APEX. После этого успешно обработаны `offload.o`, `test.o`, `clatd.o`, `dscpPolicy.o`, `netd.o`.

## Зависимость netd

В `libnetd_updatable-original.so` (102 976 байт) сравнения по VA `0xa300`, `0xa344` изменены аналогично. Копия установлена в `/system/lib64/libnetd_air1.so`, режим 0644, SELinux `system_lib_file`. В DT_NEEDED netd имя `libnetd_updatable.so` заменено на `libnetd_air1.so` с нулевым заполнением оставшихся байтов. Сам APEX не модифицировался.

Для загрузки Bionic потребовалось согласовать SONAME и BASE version definition: поле hash по файловому смещению `0xc98`, заголовок `.gnu.version_d` начинается с `0xc90`. Имена версий экспортируемых символов `LIBNETD_UPDATABLE` сохранены.

## Sockops

Исходник `references/BpfHandler-android17-qpr2-release.cpp` объяснил условие `isAtLeast26Q4 || (isAtLeast26Q2 && kernel >= 6.1)`. На Android 18 первая часть всегда истинна. Между тем соответствующий BPF sockops program в netd.o требует минимум 5.15.

В библиотеке два участка VA `0xc128..0xc14c` и `0xc414..0xc438` (по 40 байт) заменены проверкой фактической версии ядра:

```asm
ldr w8, [x22, #0x10]
lsr w9, w8, #16
cmp w9, #0x50f
b.lo skip
b attach_or_query
// пять NOP, заполнение исходного участка
```

Ограничены attach и соответствующий query именно sockops. Остальные подключения BPF, запросы и loopback-тесты сохранены. Функции sockops/L4S, которым требуется новое ядро, на 5.10 не включены. Kernelstats BTF/CO-RE также недоступны. Успешный запуск не доказывает полноценность всех сетевых функций Android 18.

Точные преобразования: `historical/scripts/prepare_dsu_apexanchor.py`, `prepare_dsu_netd510.py`, `prepare_dsu_netd_soname.py`, `prepare_dsu_sockopsgate.py`. Бинарники до/после и логические дельты находятся в `artifacts/`.
