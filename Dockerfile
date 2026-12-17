# Alpine release pinned so it changes on purpose and SBOM.md can name it.
# A rebuild with --pull (scripts/upgrade.sh does this) still picks up patch
# rebuilds of this tag: Python 3.12.x and Alpine 3.24 security fixes.
FROM python:3.12-alpine3.24

WORKDIR /app

COPY requirements.lock .

# requirements.lock pins every package, transitive ones included, with
# hashes; pip refuses anything that does not match. Regenerate it from
# requirements.txt (see the command at the top of that file).
#
# libffi is needed at runtime by cffi/cryptography (used via Authlib for
# OIDC). curl backs the docker-compose healthcheck. su-exec lets the
# entrypoint drop from root to the app user. Build-time deps (gcc, musl-dev,
# libffi-dev) are grouped under a virtual package and removed after pip
# install to keep the image lean.
RUN apk add --no-cache \
        libffi \
        curl \
        su-exec \
    && apk add --no-cache --virtual .build-deps \
        gcc \
        musl-dev \
        libffi-dev \
    && pip install --no-cache-dir --require-hashes -r requirements.lock \
    && apk del .build-deps

COPY . .

# The unprivileged user the app runs as. See docker-entrypoint.sh for why the
# container starts as root and how it stops being root before the app runs.
RUN addgroup -S -g 10001 skerry \
    && adduser -S -D -H -u 10001 -G skerry skerry \
    && mkdir -p /app/data \
    && chown -R skerry:skerry /app/data

EXPOSE 5000

ENTRYPOINT ["sh", "/app/docker-entrypoint.sh"]
# One worker process on purpose: the sync lock and the scheduler live in it.
# Threads within it (gthread), so one slow request is not the whole app.
# With the plain sync worker, a database download to a slow client, or a
# browser sitting on its Save dialog, held the only worker until the client
# finished reading. Behind Stile, which streams rather than spooling to disk,
# that could be minutes: nobody else got a page, and at GUNICORN_TIMEOUT
# gunicorn killed the worker mid-download. Now a download holds one thread.
#
# GUNICORN_TIMEOUT now restarts a worker process that stops responding, not a
# request that runs long. The Spotlight sync runs on its own thread either way.
# --no-control-socket: gunicorn 25.1 and later open a management socket under
# $HOME by default. Skerry does not use it, and the app user has no home.
CMD ["sh", "-c", "gunicorn --bind 0.0.0.0:${PORT:-5000} --workers 1 --worker-class gthread --threads ${GUNICORN_THREADS:-4} --timeout ${GUNICORN_TIMEOUT:-300} --no-control-socket 'run:app'"]
