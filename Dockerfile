FROM smallstep/step-cli:0.31.0 AS step-cli
FROM apache/apisix:3.19.0-debian
COPY --from=step-cli /usr/local/bin/step /usr/local/bin/step
ENV STEP_KTY=RSA STEP_SIZE=3072

USER root

# bootstrap tools
RUN apt-get update && apt-get install -y \
    curl jq \
    && rm -rf /var/lib/apt/lists/*

# to hold step-cli bootstrap files:
RUN mkdir /home/apisix && chown -R apisix:apisix /home/apisix

COPY entrypoint.sh /entrypoint.sh
COPY certs_renew.sh /certs_renew.sh
COPY apisix.yml /usr/local/apisix/conf/config.yaml
RUN chmod +x /*.sh

USER apisix
CMD ["tail", "-f", "/dev/null"]
