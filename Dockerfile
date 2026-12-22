FROM golang:1.24-alpine AS build
WORKDIR /src
RUN apk add --no-cache curl ca-certificates
COPY go.mod go.sum ./
RUN go mod download
COPY . .
ARG VERSION=dev
RUN go vet ./... && go test ./...
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" -o /out/nas-guestbook ./cmd/nas-guestbook
# Offline country databases (ip2region, Apache-2.0). Baked into the image and
# copied into the data volume on first run so they can be updated by file swap.
RUN mkdir -p /out/geo && \
    curl -fsSL -o /out/geo/ip2region_v4.xdb https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v4.xdb && \
    curl -fsSL -o /out/geo/ip2region_v6.xdb https://raw.githubusercontent.com/lionsoul2014/ip2region/master/data/ip2region_v6.xdb

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata
COPY --from=build /out/nas-guestbook /app/nas-guestbook
COPY --from=build /out/geo /app/geo
ENV GODEBUG=madvdontneed=1 DATA_DIR=/data ADDR=0.0.0.0:18088 TZ=Asia/Shanghai
VOLUME ["/data"]
ENTRYPOINT ["/app/nas-guestbook"]
