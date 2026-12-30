# Scanner image tags are example releases; review/update and pin digests before production use.
ARG TRIVY_IMAGE=aquasec/trivy:0.58.2
ARG GITLEAKS_IMAGE=zricethezav/gitleaks:v8.24.2
FROM ${TRIVY_IMAGE} AS trivy
FROM ${GITLEAKS_IMAGE} AS gitleaks
FROM python:3.11-slim
COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
RUN groupadd -g 10001 guard && useradd -m -u 10001 -g guard guard \
    && mkdir -p /cache/trivy /state /project && chown -R guard:guard /cache /state /project && chmod 700 /state
WORKDIR /opt/vibeguard
COPY pyproject.toml ./
COPY vibeguard ./vibeguard
COPY examples/sample-app /project
RUN pip install --no-cache-dir . "semgrep>=1.100,<2"
USER 10001:10001
ENV VIBEGUARD_PROJECT_ROOT=/project VIBEGUARD_STATE_DIR=/state TRIVY_CACHE_DIR=/cache/trivy PYTHONUNBUFFERED=1
ENTRYPOINT ["vibeguard-mcp"]
