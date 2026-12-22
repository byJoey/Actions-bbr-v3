#!/usr/bin/env bash
set -euo pipefail

repo_root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
test_root=$(mktemp -d)
trap 'rm -rf "$test_root"' EXIT
cd "$test_root"
git init -q -b main author
cd author
git config user.name byjoey
git config user.email test@example.com
printf 'old\n' > x86-64.config
printf 'old\n' > arm64.config
git add x86-64.config arm64.config
git commit -qm '初始配置'
git clone -q --bare . ../remote
git remote add origin "file://$test_root/remote"

# 模拟 checkout 在内核编译前检出的单个提交。
checkout() {
  git clone -q --depth 1 "file://$test_root/remote" "../$1"
  mkdir "../$1/generated-configs" "../$1/publish-markers"
  printf 'new\n' > "../$1/generated-configs/x86_64.config"
  printf 'new\n' > "../$1/generated-configs/arm64.config"
  touch "../$1/publish-markers/x86_64-standard"
}

publish() {
  (cd "../$1" && GITHUB_REF=refs/heads/main bash "$repo_root/scripts/update-config-baseline.sh")
}

checkout docs
printf 'license\n' > LICENSE
git add LICENSE
git commit -qm '构建期间修改许可'
git push -q origin main
publish docs
[[ $(git --git-dir=../remote rev-parse main^) == "$(git rev-parse HEAD)" ]]
[[ $(git --git-dir=../remote show main:x86-64.config) == new ]]
[[ $(git --git-dir=../remote show main:arm64.config) == old ]]

git pull -q --ff-only origin main
checkout conflict
printf 'later\n' > ../conflict/generated-configs/x86_64.config
printf 'manual\n' > x86-64.config
git commit -qam '构建期间手动修改基线'
git push -q origin main
publish conflict
[[ $(git --git-dir=../remote rev-parse main) == "$(git rev-parse HEAD)" ]]
echo '配置回写通过：保留并发提交、仅更新已发布架构、跳过已被修改的基线。'
