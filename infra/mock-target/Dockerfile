FROM python:3.12-alpine

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /srv/mock

RUN addgroup -g 1002 mockuser \
    && adduser -D -u 1002 -G mockuser -s /sbin/nologin mockuser

COPY server.py ./
RUN chown -R mockuser:mockuser /srv/mock

USER mockuser

EXPOSE 8080

CMD ["python3", "server.py"]
