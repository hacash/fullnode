# amd64 only. Pin system packages as well as the base layers.
ARG PROFILE=linux
FROM rust:1.100.1-slim-bookworm@sha256:58a798b00ab7ecb28e321b8ecab332730417120762c88fcaf145b7fe9ccf9abc AS rust
FROM node:22.13.1-bullseye-slim@sha256:2a49048c59b8171f685fc263e7cd974f79892d4949db94cb67a2e1cd96e68bda AS node

FROM python:3.12-slim-bullseye@sha256:9323da90ffa74944efca668f09ce7a0f8be95264e43dc87f2807556f1e82edbf AS linux
RUN rm -f /etc/apt/sources.list.d/* && printf '%s\n' \
    'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian/20261215T000000Z/ bullseye main' \
    'deb [check-valid-until=no] https://snapshot.debian.org/archive/debian-security/20260825T000000Z/ bullseye-security main' \
    >/etc/apt/sources.list

FROM ubuntu:22.04@sha256:9040fa528ca1bf83869d9572c53fa2047335e980ac5606774b369d3363d97591 AS desktop
COPY --from=node /usr/local/ /usr/local/
ENV DESKTOP_GLIBC_MAX=2.35

# The cross compiler needs glibc 2.34 on its host, Binaryen 116 needs 2.38.
FROM ubuntu:24.04@sha256:2cdbdced2e493da98397988c0b9d4da21e8d4e4294a9bda51ee17d2df95e246a AS noble

FROM noble AS musl
ENV PATH="/opt/musl/bin:${PATH}"

FROM noble AS sdk
COPY --from=node /usr/local/ /usr/local/

FROM ${PROFILE} AS builder
ARG PROFILE
COPY --from=rust /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=rust /usr/local/rustup/ /usr/local/rustup/
COPY --from=rust /usr/local/cargo/bin/ /usr/local/cargo/bin/
ENV RUSTUP_HOME=/usr/local/rustup PATH="/opt/python/bin:/usr/local/cargo/bin:${PATH}" \
    CMAKE_POLICY_VERSION_MINIMUM=3.5 LANG=C.UTF-8
COPY install.sh musl.sh /opt/setup/
RUN bash /opt/setup/install.sh "$PROFILE"
WORKDIR /work/fullnode
