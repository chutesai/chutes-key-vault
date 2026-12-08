#!/usr/bin/env bash
# Reproducible build of the key service image from a git commit.
#
#   images/key-vault/build.sh [--config FILE] [--epoch SECONDS] ENV OUT_DIR [COMMIT]
#
# ENV names the baked configuration: images/key-vault/config/ENV.json at COMMIT (the site's is
# `vms`). With --config FILE the configuration comes from FILE instead (a file outside this
# repository, for an environment whose configuration is not published); FILE must be named
# ENV.json and COMMIT must hold no configuration of that name. The build context is `git archive
# COMMIT` of the image's inputs (so file modes and contents are git's, never the checkout's).
# SOURCE_DATE_EPOCH is the commit time, or SECONDS with --epoch (to rebuild an image first built
# from another commit with the same inputs). BuildKit, pinned by digest, runs daemonless in a
# privileged container with no cache and writes an OCI archive with rewrite-timestamp. Prints the
# manifest digest and writes OUT_DIR/{image.tar,digest,build.json}. Two builders that run this
# with the same inputs get the same digest.
set -euo pipefail

BUILDKIT_IMAGE=moby/buildkit@sha256:de10faf919fc71ba4eb1dd7bd6449566d012b0c9436b1c61bfee21d621b009aa
usage() {
  echo "usage: build.sh [--config FILE] [--epoch SECONDS] ENV OUT_DIR [COMMIT]" >&2
  exit 2
}
config_file=
epoch=
while [ $# -gt 0 ]; do
  case $1 in
  --config)
    [ $# -ge 2 ] || usage
    config_file=$2
    shift 2
    ;;
  --epoch)
    [ $# -ge 2 ] || usage
    epoch=$2
    shift 2
    ;;
  --) shift; break ;;
  -*) usage ;;
  *) break ;;
  esac
done
[ $# -ge 2 ] && [ $# -le 3 ] || usage
env_name=$1
out=$2
commit=${3:-HEAD}
[[ $env_name =~ ^[a-z0-9][a-z0-9-]{0,62}$ ]] || {
  echo "ENV must be lower-case letters, digits and dashes: $env_name" >&2
  exit 2
}
if [ -n "$epoch" ]; then
  [[ $epoch =~ ^[1-9][0-9]{0,11}$ ]] || {
    echo "--epoch takes Unix seconds: $epoch" >&2
    exit 2
  }
fi
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
commit=$(git -C "$repo" rev-parse "$commit^{commit}")
[ -n "$epoch" ] || epoch=$(git -C "$repo" log -1 --format=%ct "$commit")
config_rel=images/key-vault/config/$env_name.json
if [ -n "$config_file" ]; then
  [ "$(basename "$config_file")" = "$env_name.json" ] || {
    echo "--config must name a file called $env_name.json" >&2
    exit 2
  }
  [ -f "$config_file" ] || {
    echo "no file $config_file" >&2
    exit 2
  }
  if git -C "$repo" cat-file -e "$commit:$config_rel" 2>/dev/null; then
    echo "$commit already holds $config_rel; build it without --config" >&2
    exit 2
  fi
else
  git -C "$repo" cat-file -e "$commit:$config_rel" || {
    echo "no config $env_name at $commit" >&2
    exit 2
  }
fi

mkdir -p "$out"
out=$(cd "$out" && pwd)
work=$(mktemp -d "${TMPDIR:-/var/tmp}/kv-build.XXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/ctx"
git -C "$repo" archive --format=tar "$commit" images/key-vault src/chutes-key-vault \
  src/chutes-attest/chutes_attest src/chutes-guest-common/chutes_guest_common | tar -x -C "$work/ctx"
if [ -n "$config_file" ]; then
  install -m 0644 "$config_file" "$work/ctx/$config_rel"
fi
config_sha256=$(sha256sum <"$work/ctx/$config_rel" | cut -c1-64)

docker run --rm --privileged \
  -v "$work/ctx:/ctx:ro" -v "$out:/out" \
  --entrypoint buildctl-daemonless.sh "$BUILDKIT_IMAGE" \
  build --frontend dockerfile.v0 \
  --local context=/ctx --local dockerfile=/ctx/images/key-vault \
  --opt filename=Dockerfile \
  --opt platform=linux/amd64 \
  --opt build-arg:SOURCE_DATE_EPOCH="$epoch" \
  --opt build-arg:VAULT_ENV="$env_name" \
  --no-cache \
  --output "type=oci,dest=/out/image.tar,rewrite-timestamp=true,oci-mediatypes=true"

digest=$(tar -xOf "$out/image.tar" index.json |
  python3 -c 'import json,sys; m=json.load(sys.stdin)["manifests"]; assert len(m)==1, m; print(m[0]["digest"])')
echo "$digest" >"$out/digest"
python3 - "$out/build.json" "$commit" "$epoch" "$env_name" "$config_sha256" "$digest" "$BUILDKIT_IMAGE" <<'EOF'
import json, socket, sys
path, commit, epoch, env, config_sha256, digest, buildkit = sys.argv[1:]
json.dump({"commit": commit, "source_date_epoch": int(epoch), "env": env,
           "config_sha256": config_sha256, "digest": digest, "buildkit": buildkit,
           "builder": socket.gethostname()}, open(path, "w"), indent=2)
EOF
echo "$digest"
