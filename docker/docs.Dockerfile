# keep in sync with HUGO_VERSION in .github/workflows/ci.yaml and .github/workflows/release.yaml
FROM ghcr.io/gohugoio/hugo:v0.150.0@sha256:50ff550780c8255fe18c05f5003300f3f5c9f297e84237edbaddafb0aa752377 AS hugo

FROM uwebarthel/asciidoctor:1.106.0@sha256:697efb70631d7a87aa2955aa79c2a8101f1bae455e4bb5026475e5d67769848e
LABEL maintainer=dadrus@gmx.de

# hadolint ignore=DL3028,DL3018
RUN apk add --no-cache --repository=https://dl-cdn.alpinelinux.org/alpine/edge/community \
    npm libstdc++ && fc-cache -f && \
    gem install asciidoctor-html5s

COPY --from=hugo /usr/bin/hugo /usr/local/bin/hugo
COPY scripts/run-docs.sh /run-docs.sh

RUN adduser -u 1000 -D docs
USER docs

WORKDIR /opt/heimdall/docs

CMD ["/run-docs.sh"]
