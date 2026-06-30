FROM docker.io/golang:1.26-alpine AS builder

WORKDIR /app

COPY go.mod go.sum ./
RUN go mod download

COPY . .

RUN CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o server .

FROM scratch

COPY --from=builder /app/server /server

ENV HOST=0.0.0.0
ENV PORT=8080
ENV PREFIX=
ENV JSON_FILE=/data/data.json
ENV DEBUG=false

VOLUME /data

EXPOSE 8080

ENTRYPOINT ["/server"]
