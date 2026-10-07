# syntax=docker/dockerfile:1
#
# The proof of concept in a linux/amd64 container: the route for the platforms on which the devnet
# cannot run natively (Linux arm64, Intel macOS, Windows), and a convenience everywhere. It holds
# the tools of docs/GETTING-STARTED.md "Tools on Linux x86_64" (except that Aiken is built from source, below),
# the zkbk fork at the tested commit, the repository with `pop` built, and the installed devnet.
# docs/GETTING-STARTED.md, section "Docker":
#
#   docker build --platform linux/amd64 -t cardano-pop .
#   docker run --rm -it --platform linux/amd64 -p 127.0.0.1:8765:8765 cardano-pop      # web UI
#   mkdir -p demo-out && docker run --rm --platform linux/amd64 -v "$PWD/demo-out:/out" cardano-pop demo
#
# On hosts that are not x86_64 (Apple silicon, Linux arm64), Docker runs the image under emulation.
# The platform is fixed because yaci-cli exists only for macOS arm64 and Linux x86_64.
FROM --platform=linux/amd64 ubuntu:24.04

ARG NODE_VERSION=v22.23.3
ARG RUST_VERSION=1.99.0
ARG AIKEN_VERSION=v1.1.24
ARG ZKBK_REPO=https://github.com/etairi/zkbk.git
ARG ZKBK_BRANCH=bls12-381-credentials
ARG ZKBK_COMMIT=6b52cb5659c1440b0cfc319cfbea40ae2dc7f3d9

# The packages of docs/GETTING-STARTED.md "Tools on Linux x86_64"; pkg-config and libssl-dev to build Aiken;
# tini as PID 1, which reaps the devnet's processes (they outlive the scripts that start them).
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      bash ca-certificates curl git python3 lsof procps build-essential xz-utils \
      pkg-config libssl-dev tini \
 && rm -rf /var/lib/apt/lists/*

# Node.js 22, the official build, checked against SHASUMS256.txt.
RUN cd /tmp \
 && curl -fsSLO "https://nodejs.org/dist/$NODE_VERSION/node-$NODE_VERSION-linux-x64.tar.xz" \
 && curl -fsSL "https://nodejs.org/dist/$NODE_VERSION/SHASUMS256.txt" | grep " node-$NODE_VERSION-linux-x64.tar.xz\$" | sha256sum -c - \
 && tar -xJf "node-$NODE_VERSION-linux-x64.tar.xz" -C /usr/local --strip-components=1 --no-same-owner \
 && rm "node-$NODE_VERSION-linux-x64.tar.xz" \
 && node --version

# Everything else belongs to the image's user ubuntu (uid 1000), as on a Linux machine.
USER ubuntu
WORKDIR /home/ubuntu
ENV PATH=/home/ubuntu/.cargo/bin:$PATH

# Rust (minimal profile).
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
      | sh -s -- -y --profile minimal --default-toolchain "$RUST_VERSION" --no-modify-path \
 && rustc --version
# Aiken v1.1.24 at ~/.aiken/bin/aiken, where pop expects it, built from crates.io: the release
# binary (aiken-x86_64-unknown-linux-musl) dies with SIGILL ("Illegal instruction") in `aiken check`
# under Docker Desktop's Rosetta emulation, while the source build runs there (the release binary
# passes `aiken check` under QEMU's x86_64 emulation). `pop onchain build` compares the scripts it
# compiles with the published onchain/plutus.json byte for byte. The registry cache is dropped
# (pop's build fetches its own).
RUN cargo install aiken --version "${AIKEN_VERSION#v}" --locked --root /home/ubuntu/.aiken \
 && rm -rf /home/ubuntu/.cargo/registry /home/ubuntu/.cargo/git /home/ubuntu/.aiken/.crates.toml /home/ubuntu/.aiken/.crates2.json \
 && /home/ubuntu/.aiken/bin/aiken --version

# The zkbk fork at the tested commit, at ../zkbk as the crates expect.
RUN git clone --quiet --branch "$ZKBK_BRANCH" "$ZKBK_REPO" zkbk \
 && git -C zkbk -c advice.detachedHead=false checkout --quiet "$ZKBK_COMMIT" \
 && git -C zkbk log -1 --format='zkbk at %H'

# The repository (.dockerignore leaves out target/, the devnet's install and the state
# directories). Build pop; cargo's cache stays, so the demo's `cargo build` has nothing to do.
COPY --chown=ubuntu:ubuntu . cardano-pop
WORKDIR /home/ubuntu/cardano-pop
RUN cargo build --release -p pop-cli \
 && target/release/pop --version \
 && (cd artifacts/keys && sha256sum -c SHA256SUMS)
# The on-chain tests; this also fetches Aiken's standard library into onchain/build/packages,
# which `pop onchain build` copies, so building the scripts later needs no network.
RUN cd onchain && ~/.aiken/bin/aiken check

# The devnet: the npm package and the components, installed into the image (docs/GETTING-STARTED.md, "Docker",
# explains the choice).
RUN devnet/install.sh

EXPOSE 8765
ENTRYPOINT ["/usr/bin/tini", "--", "/home/ubuntu/cardano-pop/docker/entrypoint.sh"]
CMD ["ui"]
