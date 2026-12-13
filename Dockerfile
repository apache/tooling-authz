FROM alpine:3.22.2
RUN apk upgrade -Ua --clean-protected
RUN apk add \
    bash \
    gcc \
    git \
    make \
    musl-dev \
    # the hooks written for Node (markdownlint): without it prek fetches a Node built for glibc, which this musl
    # image cannot run
    nodejs \
    npm \
    pipx \
    python3 \
    --no-cache
# The uv that .tool-versions names, which is the one CI uses. The copy comes last, so a change to
# .tool-versions rebuilds this layer and nothing before it. This creates /root/.local/bin.
COPY .tool-versions /tmp/.tool-versions
RUN version="$(sed -En 's/^uv +([^ ]+).*/\1/p' /tmp/.tool-versions)" \
    && pipx install "uv==${version}" \
    && rm /tmp/.tool-versions
ENV PATH="/root/.local/bin:${PATH}"

# The Python that .python-version names, which is the one CI runs. A change to .python-version rebuilds
# this layer.
COPY .python-version /tmp/.python-version
RUN uv python install "$(cat /tmp/.python-version)" \
    && rm /tmp/.python-version

# Don't pollute directory structure with __pycache__
ENV PYTHONPYCACHEPREFIX='/tmp'
ENV UV_LINK_MODE=copy

WORKDIR /run/authz
