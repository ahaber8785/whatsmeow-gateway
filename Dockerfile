# Pin the builder to the Go version in go.mod; pin whatsmeow in go.mod/go.sum.
# Never float `latest` on either.
FROM golang:1.27.5-alpine AS build
# CGO is required (go-sqlite3 dev store); alpine's golang image has no gcc.
RUN apk add --no-cache gcc musl-dev
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY *.go ./
RUN CGO_ENABLED=1 go build -o /out/whatsmeow-gateway .

FROM alpine:3.21
RUN apk add --no-cache ca-certificates tzdata && adduser -D gateway
USER gateway
COPY --from=build /out/whatsmeow-gateway /usr/local/bin/whatsmeow-gateway
EXPOSE 8080
ENTRYPOINT ["whatsmeow-gateway"]
