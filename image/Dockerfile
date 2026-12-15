# Tool runner for the alz-mgmt-dev ARC scale set (linux/amd64 only).
# Inherits /home/runner/run.sh, Node for JavaScript actions, Git, curl, jq and unzip.
FROM mcr.microsoft.com/dotnet/runtime-deps:10.0-noble AS terraform
# TERRAFORM_VERSION must match platform-configs/toolchain.json.
ARG TERRAFORM_VERSION=1.17.2
ARG TERRAFORM_SHA256=e6f16b2f0b137ee5729caa8c4e79a3bae4ee261acd198a1fcfa8584a6296605b
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl unzip \
    && curl -fsSLo /tmp/terraform.zip "https://releases.hashicorp.com/terraform/${TERRAFORM_VERSION}/terraform_${TERRAFORM_VERSION}_linux_amd64.zip" \
    && echo "${TERRAFORM_SHA256}  /tmp/terraform.zip" | sha256sum -c - \
    && unzip /tmp/terraform.zip terraform -d /out

FROM ghcr.io/actions/actions-runner:2.339.0@sha256:10b27a808cadac719f97ba54e0aad3f97de2809fae33a9d7c0e7173147952359
LABEL org.opencontainers.image.source="https://github.com/idejon-lab/runner-platform" \
      org.opencontainers.image.description="Terraform tool runner for the idejon-lab ARC scale set" \
      org.opencontainers.image.licenses="MIT"
USER root
# Jobs get no privilege escalation, so drop the upstream passwordless sudo and docker group.
RUN apt-get update \
    && apt-get install -y --no-install-recommends python3 \
    && rm -rf /var/lib/apt/lists/* \
    && gpasswd -d runner sudo \
    && gpasswd -d runner docker
COPY --from=terraform --chmod=0755 /out/terraform /usr/local/bin/terraform
USER 1001
