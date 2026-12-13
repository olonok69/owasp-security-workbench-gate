# Scanner image: the gate plus every tool it drives, for CI runners that should
# not install binaries, or to run the same versions locally:
#   docker build -f docker/Dockerfile -t appsec-gate .
#   docker run --rm -v "$PWD:/src" -w /src appsec-gate .
FROM python:3.12-slim

RUN apt-get update \
 && apt-get install -y --no-install-recommends curl ca-certificates git \
 && rm -rf /var/lib/apt/lists/*

COPY scripts/install-tools.sh /tmp/install-tools.sh
RUN bash /tmp/install-tools.sh /usr/local/bin && rm /tmp/install-tools.sh

WORKDIR /opt/appsec-gate
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip install --no-cache-dir .

RUN useradd --create-home scanner
USER scanner
# Opengrep and gitleaks read git metadata of the mounted repo owned by another uid.
RUN git config --global --add safe.directory '*'
ENTRYPOINT ["appsec-gate"]
