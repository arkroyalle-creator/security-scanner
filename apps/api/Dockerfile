FROM python:3.12-slim

ARG INSTALL_DEV=true

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /srv/api

RUN groupadd --gid 1000 appuser \
    && groupadd --gid 1050 secscan-reports \
    && useradd --uid 1000 --gid 1000 --groups 1050 --create-home --shell /usr/sbin/nologin appuser \
    && mkdir -p /var/lib/secscan/reports \
    && chown root:1050 /var/lib/secscan/reports \
    && chmod 2775 /var/lib/secscan/reports

COPY requirements.txt requirements-dev.txt ./
RUN if [ "$INSTALL_DEV" = "true" ]; then \
        pip install -r requirements-dev.txt; \
    else \
        pip install -r requirements.txt; \
    fi

COPY pyproject.toml alembic.ini ./
COPY alembic ./alembic
COPY app ./app
COPY tests ./tests

RUN chown -R appuser:appuser /srv/api

USER appuser

EXPOSE 8000

CMD ["uvicorn", "app.main:create_app", "--factory", "--host", "0.0.0.0", "--port", "8000"]
