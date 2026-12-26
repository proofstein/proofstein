# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Ottenheimer GmbH
#
# Build environment for the corpus: every toolchain the projects'
# proofstein.json files declare, in one image, so tools/build-all.sh runs as
# written on any host with Docker. See METHODOLOGY.md §8, step 4.
#
#   docker build -t proofstein-build -f tools/build.Dockerfile tools
#   docker run --rm -u "$(id -u):$(id -g)" -v "$PWD":/work -v <build-root>:/build \
#       -e HOME=/build/home -e PROOFSTEIN_BUILD_ROOT=/build -w /work \
#       proofstein-build tools/build-all.sh [ground-truth-holdout]
#
# The base image is pinned by digest and the JDK by release and SHA-256. The
# Debian packages are whatever trixie carries on the day the image is built;
# build-all.sh prints each toolchain's version, and a run records them.

# debian:trixie, resolved 2026-11-24
FROM debian@sha256:3cda3ca472ce45507a5109c6a3907093e24d9ae67d55954c9a07a45665dafba2

# C: OpenSSL 3.5 (tinyattest's ML-KEM and X25519MLKEM768), autotools for the
# wolfSSL source build, mingw-w64 for tinyattest's Windows CNG file.
# Go 1.24 (beacon-relay), Rust (sealbox), Node 20 (session-broker), Maven
# (ledger-svc), Python 3 with venv and a compiler (vaultkeeper's liboqs-python).
# Mbed TLS 3.6 (meterseal), Botan 3 (courierd), libsodium with Ruby and Bundler
# (badge-press), PHP with Composer (parcel-desk).
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential pkg-config libssl-dev openssl autoconf automake libtool \
      gcc-mingw-w64-x86-64 curl ca-certificates git cmake ninja-build \
      python3 python3-venv python3-pip python3-dev \
      nodejs npm maven golang-go cargo rustc \
      libmbedtls-dev libbotan-3-dev libsodium-dev \
      ruby ruby-dev bundler php-cli composer unzip xz-utils \
    && rm -rf /var/lib/apt/lists/*

# ledger-svc compiles for Java 21 and needs 24 or newer at run time for its
# ML-KEM path: Temurin 25.0.5.1+2.
ARG JDK_URL=https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25.0.5.1%2B2/OpenJDK25U-jdk_x64_linux_hotspot_25.0.5.1_2.tar.gz
ARG JDK_SHA256=760f91b22c3efc9bd1b64ff950598231be82928cc807e30691a0e7a2995a62c0
RUN curl -fsSL "$JDK_URL" -o /opt/jdk.tar.gz \
    && echo "$JDK_SHA256  /opt/jdk.tar.gz" | sha256sum -c - \
    && mkdir /opt/jdk && tar -xzf /opt/jdk.tar.gz -C /opt/jdk --strip-components=1 \
    && rm /opt/jdk.tar.gz
ENV JAVA_HOME=/opt/jdk PATH=/opt/jdk/bin:$PATH

# turnstile needs Node 24.7 or newer for ML-KEM and ML-DSA in node:crypto; the
# Debian Node stays first on PATH and builds session-broker.
ARG NODE24_URL=https://nodejs.org/dist/v24.24.0/node-v24.24.0-linux-x64.tar.xz
ARG NODE24_SHA256=e18f625c59096773a08eabc889e41a9b44a265478ca3ad36441b66f8216dde17
RUN curl -fsSL "$NODE24_URL" -o /opt/node24.tar.xz \
    && echo "$NODE24_SHA256  /opt/node24.tar.xz" | sha256sum -c - \
    && mkdir /opt/node24 && tar -xJf /opt/node24.tar.xz -C /opt/node24 --strip-components=1 \
    && rm /opt/node24.tar.xz
ENV NODE24_HOME=/opt/node24

# fieldpass builds with Gradle.
ARG GRADLE_URL=https://services.gradle.org/distributions/gradle-9.9.4-bin.zip
ARG GRADLE_SHA256=b2e9488498a2495d12f499d55c9a16fc48b1961ef051d384e13276e333de9f9b
RUN curl -fsSL "$GRADLE_URL" -o /opt/gradle.zip \
    && echo "$GRADLE_SHA256  /opt/gradle.zip" | sha256sum -c - \
    && unzip -q /opt/gradle.zip -d /opt && mv /opt/gradle-9.9.4 /opt/gradle \
    && rm /opt/gradle.zip

# claims-desk targets .NET 10.
ARG DOTNET_URL=https://builds.dotnet.microsoft.com/dotnet/Sdk/10.0.405/dotnet-sdk-10.0.405-linux-x64.tar.gz
ARG DOTNET_SHA512=04194d97c08e371b9a91fa0617ad23dc6b228d3f7c776201c01af1433d569f95f3f30c88c6617c3bbc70f54eb8b4c4333a8b02bdb3ec80fb684dce54e2a37da5
RUN curl -fsSL "$DOTNET_URL" -o /opt/dotnet.tar.gz \
    && echo "$DOTNET_SHA512  /opt/dotnet.tar.gz" | sha512sum -c - \
    && mkdir /opt/dotnet && tar -xzf /opt/dotnet.tar.gz -C /opt/dotnet \
    && rm /opt/dotnet.tar.gz
ENV DOTNET_ROOT=/opt/dotnet DOTNET_CLI_TELEMETRY_OPTOUT=1 DOTNET_NOLOGO=1 \
    DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=1

# flintlog uses the Zig standard library.
ARG ZIG_URL=https://ziglang.org/download/0.17.1/zig-x86_64-linux-0.17.1.tar.xz
ARG ZIG_SHA256=3581863e3cbcfd0fce0efc682ce7e9e93da96668a977791d356a26d2a7e9b17a
RUN curl -fsSL "$ZIG_URL" -o /opt/zig.tar.xz \
    && echo "$ZIG_SHA256  /opt/zig.tar.xz" | sha256sum -c - \
    && mkdir /opt/zig && tar -xJf /opt/zig.tar.xz -C /opt/zig --strip-components=1 \
    && rm /opt/zig.tar.xz

ENV PATH=/opt/gradle/bin:/opt/dotnet:/opt/zig:$PATH
