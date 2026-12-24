# syntax=docker/dockerfile:1
FROM --platform=$BUILDPLATFORM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
ARG TARGETARCH
RUN CGO_ENABLED=0 GOOS=linux GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/wirt ./cmd/wirt

# Runs as root: the NET_ADMIN capability the container gets applies to root only. The compose
# file drops every other capability.
FROM gcr.io/distroless/static-debian12
LABEL org.opencontainers.image.source=https://github.com/dirnei/wirt
LABEL org.opencontainers.image.licenses=AGPL-3.0
COPY --from=build /out/wirt /wirt
COPY LICENSE /LICENSE
VOLUME ["/data"]
ENTRYPOINT ["/wirt"]
CMD ["serve"]
