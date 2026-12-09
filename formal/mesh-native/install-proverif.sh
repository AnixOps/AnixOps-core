#!/usr/bin/env bash
# 准备固定版本的 ProVerif：从官方源码包编译，安装到 $FORMAL_TOOLS（默认 ~/.cache/mesh-native-formal）。
# 成功时在标准输出的最后一行打印 proverif 可执行文件的路径；过程信息写标准错误。
#
# 版本固定为 2.05（官网 https://bblanche.gitlabpages.inria.fr/proverif/ 提供的发布包），源码包按 SHA-256 校验，
# 校验不符即放弃。ProVerif（GPL）只在 CI 里作为外部程序运行，不进仓库、不链接进任何产物、不随任何发布件分发。
# 编译需要 OCaml（ocamlopt、ocamlyacc、ocamllex，4.14 及以上）、C 编译器、curl 与 tar。
# 系统里没有 OCaml 时，在 Debian / Ubuntu 上用 apt 安装 ocaml（Ubuntu 24.04 的 4.14，含 ocamlopt、ocamllex、ocamlyacc；
# 过渡包 ocaml-nox 在 24.04 已移除，只作为旧系统的回退；需要 root 或免密 sudo）。ProVerif 的图形界面（需要 GTK）不编。
set -euo pipefail

PROVERIF_VERSION="2.05"
PROVERIF_SHA256="4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4"
PROVERIF_URLS=(
  "https://bblanche.gitlabpages.inria.fr/proverif/proverif${PROVERIF_VERSION}.tar.gz"
  "https://opam.ocaml.org/cache/sha256/${PROVERIF_SHA256:0:2}/${PROVERIF_SHA256}"
)

tools="${FORMAL_TOOLS:-$HOME/.cache/mesh-native-formal}"
pv_dir="$tools/proverif${PROVERIF_VERSION}"
pv_bin="$pv_dir/proverif"

log() { echo "$@" >&2; }

if [ -x "$pv_bin" ]; then
  log "已有 $pv_bin"
  echo "$pv_bin"
  exit 0
fi

mkdir -p "$tools"

# ---- OCaml ----
need_ocaml=0
for tool in ocamlopt ocamlyacc ocamllex; do
  command -v "$tool" >/dev/null 2>&1 || need_ocaml=1
done
if [ "$need_ocaml" -eq 1 ]; then
  if ! command -v apt-get >/dev/null 2>&1; then
    log "::error::没有 OCaml（ocamlopt、ocamlyacc、ocamllex），也没有 apt-get。请先安装 OCaml 4.14 或更高版本。"
    exit 1
  fi
  log "安装 ocaml（apt）"
  as_root() { if [ "$(id -u)" -eq 0 ]; then "$@"; else sudo "$@"; fi; }
  as_root apt-get update -qq >&2
  # gcc：ocamlopt 链接可执行文件要用；runner 镜像里已有，这里是保险。
  if ! as_root apt-get install -y --no-install-recommends ocaml gcc >&2; then
    log "ocaml 包安装失败，回退到 ocaml-nox（旧版 Debian / Ubuntu）"
    as_root apt-get install -y --no-install-recommends ocaml-nox gcc >&2
  fi
fi
log "使用 OCaml：$(ocamlopt -version)"

# ---- 下载并校验源码包 ----
work="$(mktemp -d "$tools/build.XXXXXX")"
trap 'rm -rf "$work"' EXIT
tarball="$work/proverif.tar.gz"
ok=0
for url in "${PROVERIF_URLS[@]}"; do
  log "下载 $url"
  if curl --proto '=https' --tlsv1.2 -fsSL --retry 3 --max-time 600 -o "$tarball.part" "$url" \
     && echo "$PROVERIF_SHA256  $tarball.part" | sha256sum -c - >/dev/null 2>&1; then
    mv "$tarball.part" "$tarball"
    ok=1
    break
  fi
  log "下载失败或 SHA-256 不符，换下一个地址"
  rm -f "$tarball.part"
done
if [ "$ok" -ne 1 ]; then
  log "::error::无法取得校验和为 $PROVERIF_SHA256 的 ProVerif ${PROVERIF_VERSION} 源码包"
  exit 1
fi

# ---- 编译 ----
tar -xzf "$tarball" -C "$work"
log "编译 ProVerif ${PROVERIF_VERSION}"
(
  cd "$work/proverif${PROVERIF_VERSION}"
  # -nointeract：不编交互式模拟器（需要 GTK）。后面几个辅助工具编译失败不影响 proverif 本体。
  ./build -nointeract >"$work/build.log" 2>&1 || true
  if [ ! -x ./proverif ]; then
    tail -n 60 "$work/build.log" >&2
    exit 1
  fi
)
rm -rf "$pv_dir"
mkdir -p "$pv_dir"
cp "$work/proverif${PROVERIF_VERSION}/proverif" "$pv_bin"
cp "$work/proverif${PROVERIF_VERSION}/LICENSE" "$pv_dir/LICENSE"
log "已装好 $pv_bin"
echo "$pv_bin"
