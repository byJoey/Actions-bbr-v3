#!/usr/bin/env bash
set -euo pipefail

if [[ ${GITHUB_REF:-} != refs/heads/* ]]; then
  echo '非分支构建，不回写配置。'
  exit 0
fi

# 快进可能更新脚本本身，先在构建时的版本中读完函数。
update_baseline() {
  local base arch file
  base=$(git rev-parse HEAD)
  git fetch --no-tags origin "$GITHUB_REF"
  git merge --ff-only FETCH_HEAD

  for arch in x86_64 arm64; do
    [[ -f publish-markers/$arch-standard && -f generated-configs/$arch.config ]] || continue
    file="${arch/_/-}.config"
    if ! git diff --quiet "$base" HEAD -- "$file"; then
      echo "::warning::构建期间 $file 已修改，保留远端配置。"
      continue
    fi
    cp "generated-configs/$arch.config" "$file"
    git add -- "$file"
  done

  if git diff --cached --quiet; then
    echo '没有需要回写的配置。'
    return 0
  fi
  git -c user.name='github-actions[bot]' \
      -c user.email='41898282+github-actions[bot]@users.noreply.github.com' \
      commit -m '更新已发布内核的配置基线 [skip ci]'
  git push origin "HEAD:$GITHUB_REF"
}

update_baseline
