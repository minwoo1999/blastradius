# blastradius in a container: for CI systems without Python (GitLab, Jenkins, Buildkite, Atlantis)
# and for coding agents that run MCP servers through Docker.
#
#   docker run --rm -v "$PWD:/work" ghcr.io/minwoo1999/blastradius terraform plan.json
#   docker run --rm -i -v "$PWD:/work" ghcr.io/minwoo1999/blastradius mcp
FROM python:3.12-slim

LABEL org.opencontainers.image.source="https://github.com/minwoo1999/blastradius" \
      org.opencontainers.image.description="Find what an infrastructure change can break before you merge it." \
      org.opencontainers.image.licenses="Apache-2.0"

# git: rendering the base side of a Kubernetes change at another ref.
RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && apt-get clean

COPY pyproject.toml README.md LICENSE /src/
COPY src /src/src
RUN pip install --no-cache-dir /src \
 && useradd --uid 10001 --create-home blastradius \
 && git config --system --add safe.directory '*'

USER 10001
WORKDIR /work
ENTRYPOINT ["blastradius"]
CMD ["--help"]
