FROM python:3.12-slim

ARG INSTALL_DEV=true

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv/scanner

RUN groupadd --gid 1001 scanner \
    && useradd --uid 1001 --gid 1001 --create-home --shell /usr/sbin/nologin scanner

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
