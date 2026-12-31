FROM golang:1.25-alpine AS builder

WORKDIR /src

COPY go.mod go.sum* ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/kloud ./cmd/kloud

FROM alpine:3.21

RUN apk add --no-cache ca-certificates tzdata \
 && addgroup -S kloud && adduser -S -G kloud kloud \
 && mkdir -p /data && chown -R kloud:kloud /data

COPY --from=builder /out/kloud /usr/local/bin/kloud

ENV KLOUD_S3_ADDR=:9000 \
    KLOUD_CONSOLE_ADDR=:9001 \
    KLOUD_DATA_DIR=/data

USER kloud
VOLUME ["/data"]
EXPOSE 9000 9001

ENTRYPOINT ["/usr/local/bin/kloud"]
