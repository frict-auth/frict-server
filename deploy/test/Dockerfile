# The deployment server: Ubuntu with sshd, sudo and a Docker daemon.
FROM docker.io/library/docker:29.10.2-dind@sha256:2e5afaf0dca61bfd7da2939d4d446772b9fdcd2f9da0d18a4613d4a454dfb30c AS docker

FROM docker.io/library/ubuntu:noble-20261120.1@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl iptables openssh-server sudo
COPY --from=docker /usr/local/bin/ /usr/local/bin/
COPY --from=docker /usr/local/libexec/docker/ /usr/local/libexec/docker/
RUN groupadd --system docker && mkdir /run/sshd
CMD ["sh", "-c", "/usr/sbin/sshd && exec dind dockerd"]
