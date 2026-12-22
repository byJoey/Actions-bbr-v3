#!/usr/bin/env bash
set -euo pipefail

kernel=${1:?请传入从 amd64 内核包解出的 vmlinuz 路径}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# 只在虚拟机里运行 init，不挂宿主磁盘。启动到用户态再检查内置的 BBR。
mkdir -p "$work/root/proc" "$work/root/sys"
cp "$(command -v busybox)" "$work/root/busybox"
cat > "$work/root/init" <<'INIT'
#!/busybox sh
set -eu
/busybox mount -t proc proc /proc
/busybox mount -t sysfs sysfs /sys
read -r cc < /proc/sys/net/ipv4/tcp_congestion_control
read -r version < /sys/module/tcp_bbr/version
echo "TCP_DEFAULT=$cc BBR_VERSION=$version"
/busybox reboot -f
INIT
chmod +x "$work/root/init"
(cd "$work/root" && printf '%s\n' busybox init proc sys | cpio -o -H newc) > "$work/initramfs"

# Ivy Bridge 没有 AVX2、BMI1 和 BMI2，能发现误带 x86-64-v3 指令的内核。
if ! timeout 90 qemu-system-x86_64 -nodefaults -no-user-config -no-reboot \
  -machine pc,accel=tcg -cpu IvyBridge -m 1G -display none -serial stdio -nic none \
  -kernel "$kernel" -initrd "$work/initramfs" -append 'console=ttyS0 panic=1' \
  > "$work/boot.log" 2>&1 || grep -q 'Kernel panic' "$work/boot.log" ||
  ! grep -q '^TCP_DEFAULT=bbr BBR_VERSION=3[[:space:]]*$' "$work/boot.log"; then
  tail -n 80 "$work/boot.log" >&2
  echo 'Ivy Bridge 启动或 BBRv3 检查失败。' >&2
  exit 1
fi
echo 'Ivy Bridge 已进入用户态，默认拥塞控制为 BBRv3。'
