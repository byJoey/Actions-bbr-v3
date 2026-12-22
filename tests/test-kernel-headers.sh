#!/usr/bin/env bash
set -euo pipefail

[[ $# == 2 ]] || { echo '请提供一个 headers 包和本次构建的 .config。' >&2; exit 1; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
release=$(dpkg-deb -f "$1" Package)
headers="$work/usr/src/$release"
dpkg-deb --extract "$1" "$work"
cmp "$2" "$headers/.config"

if [[ $(dpkg-deb -f "$1" Architecture) == amd64 ]]; then
    for tool in scripts/basic/fixdep scripts/mod/modpost tools/objtool/objtool; do
        notes=$(LC_ALL=C readelf -n "$headers/$tool")
        if grep -Eq 'ISA needed:.*x86-64-v[2-4]' <<< "$notes"; then
            echo "$tool 要求高于通用 x86-64 的指令集，停止发布。" >&2
            exit 1
        fi
    done
fi

# 不能借用完整源码树里的工具，否则无法发现发布包中的 fixdep、objtool 或编译器参数不兼容。
mkdir "$work/mod"
printf 'obj-m := smoke.o\n' > "$work/mod/Makefile"
cat > "$work/mod/smoke.c" <<'C'
#include <linux/module.h>

static int __init smoke_init(void) { return 0; }
static void __exit smoke_exit(void) { }
module_init(smoke_init);
module_exit(smoke_exit);
MODULE_LICENSE("GPL");
C
make -C "$headers" M="$work/mod" modules
test -s "$work/mod/smoke.ko"
echo "$release 外部模块编译通过。"
