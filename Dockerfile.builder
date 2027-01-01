FROM --platform=linux/amd64 debian:bookworm-slim
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
    build-essential ca-certificates curl file gawk gettext git libncurses5-dev \
    libssl-dev python3 python3-distutils rsync swig unzip wget xz-utils zlib1g-dev \
    zstd cpio patch bzip2 \
    && rm -rf /var/lib/apt/lists/*
RUN useradd -m -u 1000 builder
USER builder
WORKDIR /build
