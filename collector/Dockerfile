FROM 127.0.0.1:5001/rockylinux:9
RUN dnf install -y --allowerasing procps-ng iproute util-linux curl jq tar gzip cronie sysstat findutils && dnf clean all
RUN curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh | sh -s -- -b /usr/local/bin
COPY scripts/ /scripts/
COPY collect.sh /collect.sh
RUN chmod +x /scripts/*.sh /collect.sh
CMD ["sh", "-c", "while true; do /collect.sh; sleep 60; done"]
