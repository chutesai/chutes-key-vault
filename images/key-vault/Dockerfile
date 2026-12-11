# The key service's Confidential Space image (chutes-key-vault). Reproducible: every input is pinned
# (the base by digest, the wheels by hash, the source by git commit), the build runs with
# SOURCE_DATE_EPOCH and BuildKit's rewrite-timestamp, and file modes are normalized, so two
# builders produce the same manifest digest. Build with images/key-vault/build.sh.
ARG BASE=python:3.12-slim-bookworm@sha256:935c3c5b12357a7e10caa9c1e6ca5692344d97cf229832ef584be2cec9fc03df

FROM ${BASE} AS build
ARG SOURCE_DATE_EPOCH
ARG VAULT_ENV
ENV PIP_DISABLE_PIP_VERSION_CHECK=1 PIP_NO_CACHE_DIR=1 PYTHONDONTWRITEBYTECODE=1
COPY images/key-vault/requirements.lock /tmp/requirements.lock
RUN python -m pip install --no-deps --require-hashes --no-compile --only-binary=:all: \
      --target /opt/kv/site -r /tmp/requirements.lock \
 && rm -rf /opt/kv/site/bin
COPY src/chutes-key-vault/chutes_key_vault /opt/kv/app/chutes_key_vault
COPY src/chutes-attest/chutes_attest /opt/kv/app/chutes_attest
COPY src/chutes-guest-common/chutes_guest_common/__init__.py \
     src/chutes-guest-common/chutes_guest_common/custody_crypto.py \
     src/chutes-guest-common/chutes_guest_common/custody_contracts.py \
     src/chutes-guest-common/chutes_guest_common/report_data_tags.py \
     src/chutes-guest-common/chutes_guest_common/runtime_events.py \
     /opt/kv/app/chutes_guest_common/
COPY images/key-vault/config/${VAULT_ENV}.json /opt/kv/etc/config.json
RUN find /opt/kv -name __pycache__ -prune -exec rm -rf {} + \
 && chmod -R u=rwX,go=rX /opt/kv \
 && find /opt/kv -exec touch -h -d "@${SOURCE_DATE_EPOCH}" {} +

FROM ${BASE}
ARG SOURCE_DATE_EPOCH
COPY --from=build /opt/kv /opt/kv
ENV PYTHONPATH=/opt/kv/app:/opt/kv/site \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    CHUTES_KEY_VAULT_CONFIG=/opt/kv/etc/config.json
LABEL "tee.launch_policy.allow_cmd_override"="false" \
      "tee.launch_policy.allow_env_override"="" \
      "tee.launch_policy.log_redirect"="always" \
      "tee.launch_policy.monitoring_memory_allow"="never"
EXPOSE 8443
ENTRYPOINT ["python", "-I", "-c", "import sys; sys.path[:0] = ['/opt/kv/app', '/opt/kv/site']; from chutes_key_vault.server import main; main()"]
