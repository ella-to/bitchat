# Public bitchat-pq relay.
#   docker build -t bitchat-relay .
#   docker run -p 8080:8080 -v relay-data:/data bitchat-relay
FROM golang:1.27 AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/bitchat-relay ./cmd/bitchat-relay

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/bitchat-relay /bitchat-relay
VOLUME /data
EXPOSE 8080
ENTRYPOINT ["/bitchat-relay", "-listen", ":8080", "-id", "/data/relay.id"]
