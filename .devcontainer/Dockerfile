FROM mcr.microsoft.com/devcontainers/python:1-3.12-bookworm

# Remove unused Yarn repository with broken GPG signing key.
# Preserve signature verification for all other repositories.
RUN rm -f /etc/apt/sources.list.d/yarn*.list \
          /etc/apt/sources.list.d/yarn*.sources \
    && apt-get update \
    && apt-get install -y --no-install-recommends curl ca-certificates gnupg jq binutils \
    && mkdir -p /etc/apt/keyrings \
    && curl -fsSL https://deb.nodesource.com/gpgkey/nodesource-repo.gpg.key | gpg --dearmor -o /etc/apt/keyrings/nodesource.gpg \
    && echo "deb [signed-by=/etc/apt/keyrings/nodesource.gpg] https://deb.nodesource.com/node_22.x nodistro main" > /etc/apt/sources.list.d/nodesource.list \
    && apt-get update \
    && apt-get install -y --no-install-recommends nodejs \
    && curl -LsSf https://astral.sh/uv/install.sh | env UV_INSTALL_DIR=/usr/local/bin sh \
    && rm -rf /var/lib/apt/lists/*
