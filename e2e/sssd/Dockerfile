FROM docker.io/library/ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      sssd-ldap libpam-sss libnss-sss pamtester ldap-utils ca-certificates \
 && rm -rf /var/lib/apt/lists/*
RUN sed -i -E 's/^(passwd|group):(.*)$/\1:\2 sss/' /etc/nsswitch.conf \
 && useradd -m -G sudo breakglass \
 && printf 'auth required pam_sss.so\naccount required pam_permit.so\n' > /etc/pam.d/frict-test
COPY entrypoint.sh /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
