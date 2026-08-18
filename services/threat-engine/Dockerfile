FROM golang:1.21-alpine AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o threat-engine .

FROM alpine:3.19
RUN apk --no-cache add ca-certificates
RUN addgroup -S sentinel && adduser -S sentinel -G sentinel
WORKDIR /app
COPY --from=builder --chown=sentinel:sentinel /app/threat-engine .

USER sentinel

CMD ["./threat-engine"]
