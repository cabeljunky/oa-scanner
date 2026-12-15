# Docker Hardened Image (DHI) for Go — "-dev" variant includes a shell and apt,
# which a dev container needs. Requires: docker login dhi.io
# Dependabot updates the tag (.github/dependabot.yml); keep it a literal.
FROM dhi.io/golang:1.27-debian13-dev

ARG USERNAME=dev
ARG USER_UID=1000
ARG USER_GID=${USER_UID}

USER root

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl git less openssh-client passwd sudo \
    && rm -rf /var/lib/apt/lists/*

RUN groupadd --gid ${USER_GID} ${USERNAME} \
    && useradd --uid ${USER_UID} --gid ${USER_GID} -m -s /bin/bash ${USERNAME} \
    && echo "${USERNAME} ALL=(root) NOPASSWD:ALL" > /etc/sudoers.d/${USERNAME} \
    && chmod 0440 /etc/sudoers.d/${USERNAME}

USER ${USERNAME}
ENV GOPATH=/home/${USERNAME}/go
ENV PATH=${GOPATH}/bin:/usr/local/go/bin:${PATH}

RUN go install golang.org/x/tools/gopls@latest \
    && go install github.com/go-delve/delve/cmd/dlv@latest \
    && go install honnef.co/go/tools/cmd/staticcheck@latest
