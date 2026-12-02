FROM mcr.microsoft.com/devcontainers/python:1-3.12-bookworm

# Remove unused Yarn repository with broken GPG signing key.
# Preserve signature verification for all other repositories.
RUN rm -f /etc/apt/sources.list.d/yarn*.list \
          /etc/apt/sources.list.d/yarn*.sources \
    && apt-get update \
    && rm -rf /var/lib/apt/lists/*
