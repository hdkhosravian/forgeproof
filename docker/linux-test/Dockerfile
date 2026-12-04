FROM node:20-bookworm AS node
FROM python:3.12-bookworm
COPY --from=node /usr/local/bin/node /usr/local/bin/node
RUN pip install --no-cache-dir cryptography==50.0.0
RUN git config --global --add safe.directory '*'
WORKDIR /work
