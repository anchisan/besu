# syntax=docker/dockerfile:1

############################
# 1) Build stage (JDK 21)
############################
FROM eclipse-temurin:21-jdk-jammy AS builder

WORKDIR /src

# Tools needed for building (git optional if you copy local repo)
RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates curl unzip \
  && rm -rf /var/lib/apt/lists/*

# Copy source code into the image (assumes you run docker build from repo root)
COPY . .

# Ensure gradlew is executable
RUN chmod +x ./gradlew

# Build Besu distribution tar (includes your custom precompile code)
# distTar produces: build/distributions/besu-*.tar.gz
RUN ./gradlew --no-daemon clean distTar

############################
# 2) Runtime stage (JRE 21)
############################
FROM eclipse-temurin:21-jre-jammy

ENV BESU_HOME=/opt/besu
WORKDIR ${BESU_HOME}

# minimal tools for extracting
RUN apt-get update \
  && apt-get install -y --no-install-recommends tar \
  && rm -rf /var/lib/apt/lists/*

# Copy the built distribution tar from builder and extract
# (Pattern matches the distTar output)
COPY --from=builder /src/build/distributions/besu-*.tar.gz /tmp/besu.tar.gz

RUN set -eux; \
  mkdir -p "${BESU_HOME}"; \
  tar -xzf /tmp/besu.tar.gz -C "${BESU_HOME}" --strip-components=1; \
  rm -f /tmp/besu.tar.gz

# Run as non-root (recommended)
RUN useradd -r -u 10001 -m -d /home/besu besu \
  && chown -R besu:besu "${BESU_HOME}"
USER besu

# Common ports: P2P (tcp/udp), RPC, WS, GraphQL, Metrics
EXPOSE 30303 30303/udp 8545 8546 8547 9545

ENTRYPOINT ["/opt/besu/bin/besu"]
