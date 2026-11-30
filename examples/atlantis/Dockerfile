# Atlantis image with blastradius on PATH. Works for both the Alpine and the -debian tags.
FROM ghcr.io/runatlantis/atlantis:v0.30.0

USER root
RUN if command -v apk >/dev/null; then apk add --no-cache python3 py3-pip git; \
    else apt-get update && apt-get install -y --no-install-recommends python3 python3-pip git; fi \
 && pip3 install --no-cache-dir --break-system-packages \
      "iac-blastradius @ git+https://github.com/minwoo1999/blastradius@v0.4.0" \
 && blastradius --version
USER atlantis
