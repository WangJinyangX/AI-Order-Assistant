# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
FROM python:3.13-alpine3.24@sha256:7984cf56ceaddebe4fefeb75d64000b9f45d8b77b11a09b24524da6cdc3af0c8 AS installed
WORKDIR /app
RUN apk upgrade --no-cache
COPY requirements.txt .
COPY requirements.lock.txt .
RUN pip install --no-cache-dir -r requirements.txt -r requirements.lock.txt && pip check
FROM installed AS runtime
# Installers and their vendored dependencies are unnecessary in a read-only runtime.
RUN python -m pip uninstall -y pip && rm -rf /usr/local/lib/python3.13/ensurepip
COPY app ./app
RUN addgroup -g 10001 app && adduser -D -H -u 10001 -G app app \
    && mkdir -p /app/metrics && chown -R app:app /app
USER 10001:10001
EXPOSE 8800
ARG VCS_REF=development
LABEL org.opencontainers.image.revision=$VCS_REF
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8800"]
