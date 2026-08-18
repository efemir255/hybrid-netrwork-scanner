# syntax=docker/dockerfile:1
#
# Hybrid Network Scanner — multi-stage build.
#
#   builder: compiles src/c/packet_parser.c -> build/libpacketparser.so
#   runtime: minimal Debian + Python, no compiler toolchain, non-root user
#
# Raw-socket flag capture needs CAP_NET_RAW at *run* time, not build time:
#   docker run --rm --cap-add=NET_RAW hybrid-network-scanner --target ...
# Without --cap-add=NET_RAW the tool still works — it automatically falls
# back to a plain TCP connect scan with the FLAGS column left blank.

# ---- Stage 1: build the C shared library -----------------------------------
FROM debian:bookworm-slim AS builder

RUN apt-get update && \
    apt-get install -y --no-install-recommends gcc make && \
    rm -rf /var/lib/apt/lists/*

WORKDIR /build
COPY Makefile ./
COPY src/c/ src/c/

RUN make build

# ---- Stage 2: lean runtime ---------------------------------------------------
FROM python:3.12-slim-bookworm AS runtime

LABEL org.opencontainers.image.title="hybrid-network-scanner" \
      org.opencontainers.image.description="Hybrid C/Python network scanner and packet analyzer"

WORKDIR /app

# Runtime is intentionally stdlib-only; requirements.txt exists for the
# test/dev workflow (pytest), not for the image's execution path.
COPY --from=builder /build/build/libpacketparser.so ./build/libpacketparser.so
COPY src/python/ src/python/

RUN useradd --create-home --shell /usr/sbin/nologin scanner && \
    chown -R scanner:scanner /app
USER scanner

ENTRYPOINT ["python3", "src/python/main.py"]
CMD ["--help"]
