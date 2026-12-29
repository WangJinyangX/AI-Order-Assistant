# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
FROM python:3.13.18-alpine3.24@sha256:9ef1a599f863231c3d91e941389bfdc4a2d6070557243d54df1a4e57015b960e AS installed
WORKDIR /app
RUN apk upgrade --no-cache && apk add --no-cache 'libcrypto3>=3.5.9-r2' 'libssl3>=3.5.9-r2'
COPY remove-bundled-pip.py /tmp/remove-bundled-pip.py
RUN python -B /tmp/remove-bundled-pip.py && rm /tmp/remove-bundled-pip.py
COPY requirements.txt requirements.lock.txt wheel-lock.json install-locked.py ./
RUN python -B install-locked.py --venv /app/.venv --work /app/build-tools --inventory /app/python-installed.json
ENV PATH="/app/.venv/bin:$PATH"
FROM installed AS runtime
# The actual installation tool/wheel build inputs are scanned in installed;
# keep only the verified application venv in the read-only runtime.
RUN rm -rf /app/build-tools /usr/local/lib/python3.13/ensurepip \
    && rm /app/install-locked.py /app/wheel-lock.json /app/python-installed.json
COPY app ./app
RUN addgroup -g 10001 app && adduser -D -H -u 10001 -G app app \
    && mkdir -p /app/metrics && chown -R app:app /app
USER 10001:10001
EXPOSE 8800
ARG VCS_REF=development
LABEL org.opencontainers.image.revision=$VCS_REF
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8800"]
