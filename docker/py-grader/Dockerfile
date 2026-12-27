FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN mkdir -p /runner
COPY harness.py /runner/harness.py
RUN chown -R root:root /runner \
    && chmod 0555 /runner \
    && chmod 0444 /runner/harness.py

WORKDIR /tmp
USER 65534:65534
