FROM python:3.12-slim

ARG INSTALL_DEV=true

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    XDG_CACHE_HOME=/tmp/.cache

WORKDIR /srv/scanner

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        libpango-1.0-0 \
        libpangoft2-1.0-0 \
        libcairo2 \
        libgdk-pixbuf-2.0-0 \
        libffi-dev \
        shared-mime-info \
        fonts-dejavu-core \
        fonts-noto-core \
    && fc-cache -f \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid 1001 scanner \
    && groupadd --gid 1050 secscan-reports \
    && useradd --uid 1001 --gid 1001 --groups 1050 --create-home --shell /usr/sbin/nologin scanner \
    && mkdir -p /var/lib/secscan/reports \
    && chown root:1050 /var/lib/secscan/reports \
    && chmod 2775 /var/lib/secscan/reports

COPY requirements.txt requirements-dev.txt ./
RUN if [ "$INSTALL_DEV" = "true" ]; then \
        pip install -r requirements-dev.txt; \
    else \
        pip install -r requirements.txt; \
    fi

COPY pyproject.toml ./
COPY scanner_worker ./scanner_worker
COPY tests ./tests

RUN chown -R scanner:scanner /srv/scanner

USER scanner

CMD ["arq", "scanner_worker.worker.WorkerSettings"]
