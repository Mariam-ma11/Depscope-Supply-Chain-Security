FROM node:22-alpine AS web
WORKDIR /src/frontend
COPY frontend/package*.json ./
RUN npm ci
COPY frontend/ ./
RUN npm run build

FROM golang:1.27-alpine AS build
WORKDIR /src/backend
COPY backend/go.* ./
RUN go mod download
COPY backend/ ./
COPY --from=web /src/backend/web/dist ./web/dist
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o /out/depscope ./cmd/depscope
# The four scanners are downloaded here and checked against the approved checksums.
RUN DEPSCOPE_TOOLS_DIR=/out/tools /out/depscope tools

FROM alpine:3.22
RUN apk add --no-cache git ca-certificates tzdata && adduser -D -u 10001 depscope && mkdir -p /data && chown depscope /data
COPY --from=build /out/ /app/
USER depscope
ENV DEPSCOPE_TOOLS_DIR=/app/tools DEPSCOPE_DATA_DIR=/data DEPSCOPE_ADDR=0.0.0.0:8080
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=5s --start-period=30s CMD wget -qO- http://127.0.0.1:8080/api/health || exit 1
ENTRYPOINT ["/app/depscope"]
CMD ["serve"]
