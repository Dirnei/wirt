# syntax=docker/dockerfile:1
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/wirt ./cmd/wirt

# Runs as root: the NET_ADMIN capability the container gets applies to root only. The compose
# file drops every other capability.
FROM gcr.io/distroless/static-debian12
COPY --from=build /out/wirt /wirt
VOLUME ["/data"]
ENTRYPOINT ["/wirt"]
CMD ["serve"]
