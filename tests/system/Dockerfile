ARG BASE=ubuntu:22.04
FROM ${BASE}
RUN apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -qq -y --no-install-recommends systemd systemd-sysv nginx-light openssh-server openssh-client sshpass curl iproute2 nftables procps python3 docker.io >/dev/null \
 && useradd -m -s /bin/bash deploy && echo 'deploy:right-password' | chpasswd && rm -f /etc/nginx/sites-enabled/default \
 && systemctl mask docker.service docker.socket containerd.service systemd-resolved systemd-networkd systemd-logind getty.target console-getty.service apt-daily.timer apt-daily-upgrade.timer
CMD ["/sbin/init"]
