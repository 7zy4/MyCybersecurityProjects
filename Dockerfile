# Base images are pinned to the multi-platform index digest; tag and digest are reviewed and updated together by hand.
#
# Stages run from the least to the most often changed, so an edit to the application rebuilds only the last layers:
#   builder        Python dependencies (pip cache mount; hashes required)
#   runtime-base   OS libraries, the socify user and its directories, the dependencies; no application source
#   app            the files the services run (an explicit list) and their bytecode
#   runtime        the web service and the workers
#   analysis-base  runtime-base with the sandbox libraries and a warmed Fontconfig cache; no application source
#   analysis       the isolated analysis service
#   ingress        NGINX and its configuration only: no Python dependencies and no application code
# apt and pip download into BuildKit cache mounts, which are never part of an image.
FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS builder
ENV PIP_DISABLE_PIP_VERSION_CHECK=1
WORKDIR /build
COPY requirements.txt .
RUN --mount=type=cache,target=/root/.cache/pip --mount=type=secret,id=build_ca if [ -f /run/secrets/build_ca ]; then export PIP_CERT=/run/secrets/build_ca; fi; python -m venv /venv && /venv/bin/pip install --require-hashes -r requirements.txt

FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS runtime-base
# docker-clean is removed so downloaded packages stay in the apt cache mount for the next build.
RUN --mount=type=secret,id=build_ca,mode=0444 --mount=type=cache,target=/var/cache/apt,sharing=locked --mount=type=cache,target=/var/lib/apt/lists,sharing=locked build_ca_path=/etc/ssl/certs/ca-certificates.crt; if [ -f /run/secrets/build_ca ]; then build_ca_path=/run/secrets/build_ca; fi; rm -f /etc/apt/apt.conf.d/docker-clean && sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources && apt-get -o Acquire::https::CaInfo="$build_ca_path" update && apt-get -o Acquire::https::CaInfo="$build_ca_path" install --yes --no-install-recommends libpango-1.0-0 libpangoft2-1.0-0 libharfbuzz-subset0
ENV PATH=/venv/bin:$PATH PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 SOCIFY_ENV=production SOCIFY_DATABASE=/data/socify.db SOCIFY_HOST=0.0.0.0 SOCIFY_PORT=5000
# /app stays root-owned: the socify user reads and runs the application and writes only to the runtime mounts.
RUN groupadd --gid 10001 socify && useradd --uid 10001 --gid socify --no-create-home --shell /usr/sbin/nologin socify && mkdir -p /app /data /analysis-ipc /backups /outbox && chown socify:socify /data /analysis-ipc /backups /outbox
COPY --from=builder /venv /venv
WORKDIR /app

FROM runtime-base AS app
# Only what the services run, the most often edited last; tests, docs and tools never enter an image (and never
# invalidate one). deploy/ belongs to the ingress, which copies its NGINX configuration itself. .dockerignore still
# drops bytecode and local files inside these folders.
COPY LICENSE THIRD_PARTY_NOTICES.md app.py gunicorn.conf.py ./
COPY data ./data
COPY templates ./templates
COPY static ./static
# The service commands, health checks and operator tools by name: demo, Codespaces, local development and test-runner
# scripts never enter an image (tests/unit/test_container_health.py keeps this list and the scripts folder in step).
COPY scripts/__init__.py scripts/environment.py scripts/healthcheck.py scripts/migrate.py \
    scripts/run_ai_worker.py scripts/run_analysis_service.py scripts/run_autopsy_worker.py scripts/run_egress_worker.py \
    scripts/run_import_worker.py scripts/backup.py scripts/backup_scheduler.py scripts/restore.py \
    scripts/bootstrap_team.py scripts/mssp.py scripts/load_attack_snapshot.py scripts/rotate_credential_key.py ./scripts/
COPY socify ./socify
# Byte-compile once at build time: every isolated analysis run is a fresh interpreter that would otherwise recompile
# the SOCify modules it imports (PYTHONDONTWRITEBYTECODE stops it caching them at run time).
RUN python -m compileall -q -j 0 /app/socify /app/scripts

FROM app AS runtime
USER socify
EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["python", "/app/scripts/healthcheck.py", "http", "http://127.0.0.1:5000/health/ready"]
CMD ["gunicorn", "--config", "gunicorn.conf.py", "app:app"]

FROM runtime-base AS analysis-base
# The analysis service holds no database, outbox or backup: their directories are removed, so a volume mounted there
# by mistake is refused at start-up (scripts/run_analysis_service.py) rather than used.
RUN --mount=type=secret,id=build_ca,mode=0444 --mount=type=cache,target=/var/cache/apt,sharing=locked --mount=type=cache,target=/var/lib/apt/lists,sharing=locked build_ca_path=/etc/ssl/certs/ca-certificates.crt; if [ -f /run/secrets/build_ca ]; then build_ca_path=/run/secrets/build_ca; fi; apt-get -o Acquire::https::CaInfo="$build_ca_path" update && apt-get -o Acquire::https::CaInfo="$build_ca_path" install --yes --no-install-recommends libseccomp2 fontconfig && rm -rf /data /outbox /backups
# Warm the system Fontconfig cache at build time, in the read-only image: the report process may read
# /var/cache/fontconfig inside its Landlock boundary, so no render spends CPU scanning the font directories. The
# report faces are loaded by WeasyPrint from /app/static/fonts, so this layer does not depend on the application.
RUN fc-cache -f && test -n "$(ls -A /var/cache/fontconfig)"

FROM analysis-base AS analysis
COPY --from=app /app /app
HEALTHCHECK NONE
ENV SOCIFY_ISOLATED_ANALYSIS_CONTAINER=1
USER socify
ENTRYPOINT ["env", "-u", "SOCIFY_DATABASE"]
CMD ["python", "-m", "scripts.run_analysis_service"]

FROM python:3.12-slim@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b AS ingress
RUN --mount=type=secret,id=build_ca,mode=0444 --mount=type=cache,target=/var/cache/apt,sharing=locked --mount=type=cache,target=/var/lib/apt/lists,sharing=locked build_ca_path=/etc/ssl/certs/ca-certificates.crt; if [ -f /run/secrets/build_ca ]; then build_ca_path=/run/secrets/build_ca; fi; rm -f /etc/apt/apt.conf.d/docker-clean && sed -i 's|http://deb.debian.org|https://deb.debian.org|g' /etc/apt/sources.list.d/debian.sources && apt-get -o Acquire::https::CaInfo="$build_ca_path" update && apt-get -o Acquire::https::CaInfo="$build_ca_path" install --yes --no-install-recommends nginx
RUN groupadd --gid 10001 socify && useradd --uid 10001 --gid socify --no-create-home --shell /usr/sbin/nologin socify
COPY deploy/nginx.conf /app/deploy/nginx.conf
# The health check is the same standard-library script the web service runs; it asks the application's readiness URL
# through NGINX, so the ingress is healthy only while it can reach a ready application.
COPY scripts/healthcheck.py /app/scripts/healthcheck.py
USER socify
EXPOSE 5000
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 CMD ["python", "/app/scripts/healthcheck.py", "http", "http://127.0.0.1:5000/health/ready"]
CMD ["nginx", "-c", "/app/deploy/nginx.conf", "-g", "daemon off;"]

# Test images: opt-in, built only by scripts/run_tests_docker.* and docker-compose.test.yml, never by the service stack.
# They add the development dependencies, Chromium and the report tools on top of the analysis base once, so a test run
# starts in seconds and installs nothing.
FROM analysis-base AS test
USER root
COPY requirements.txt requirements-dev.txt /tmp/requirements/
RUN --mount=type=cache,target=/root/.cache/pip --mount=type=secret,id=build_ca if [ -f /run/secrets/build_ca ]; then export PIP_CERT=/run/secrets/build_ca; fi; /venv/bin/pip install --require-hashes -r /tmp/requirements/requirements-dev.txt && rm -rf /tmp/requirements
RUN mkdir -p /work && chown socify:socify /work
ENV HOME=/tmp PYTHONDONTWRITEBYTECODE=1
WORKDIR /work
USER socify
CMD ["python", "-m", "pytest", "-q"]

FROM test AS test-e2e
USER root
# poppler: pdftotext and pdftoppm read rendered reports.
RUN --mount=type=secret,id=build_ca,mode=0444 --mount=type=cache,target=/var/cache/apt,sharing=locked --mount=type=cache,target=/var/lib/apt/lists,sharing=locked build_ca_path=/etc/ssl/certs/ca-certificates.crt; if [ -f /run/secrets/build_ca ]; then build_ca_path=/run/secrets/build_ca; fi; apt-get -o Acquire::https::CaInfo="$build_ca_path" update && apt-get -o Acquire::https::CaInfo="$build_ca_path" install --yes --no-install-recommends poppler-utils
ENV PLAYWRIGHT_BROWSERS_PATH=/ms-playwright
# Playwright runs apt itself and downloads the browser with Node, so the build CA reaches them through a temporary apt
# setting (removed in the same step) and NODE_EXTRA_CA_CERTS.
RUN --mount=type=secret,id=build_ca,mode=0444 --mount=type=cache,target=/var/cache/apt,sharing=locked --mount=type=cache,target=/var/lib/apt/lists,sharing=locked if [ -f /run/secrets/build_ca ]; then echo 'Acquire::https::CaInfo "/run/secrets/build_ca";' > /etc/apt/apt.conf.d/99-build-ca && export NODE_EXTRA_CA_CERTS=/run/secrets/build_ca; fi; /venv/bin/python -m playwright install --with-deps chromium; status=$?; rm -f /etc/apt/apt.conf.d/99-build-ca; [ "$status" -eq 0 ] && chmod -R a+rX /ms-playwright
# axe-core for the accessibility checks: the same script CI runs, which verifies the registry's published SHA-512.
COPY tools/fetch_axe_core.py /tmp/fetch_axe_core.py
RUN --mount=type=secret,id=build_ca,mode=0444 if [ -f /run/secrets/build_ca ]; then export SSL_CERT_FILE=/run/secrets/build_ca; fi; python /tmp/fetch_axe_core.py /work/node_modules/axe-core/axe.min.js && rm /tmp/fetch_axe_core.py && chown -R socify:socify /work
USER socify
