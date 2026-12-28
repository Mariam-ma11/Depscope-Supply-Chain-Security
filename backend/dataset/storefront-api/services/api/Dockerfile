FROM alpine:3.10.2
RUN apk add --no-cache nodejs npm
WORKDIR /app
COPY . .
RUN npm ci --production
CMD ["node", "src/server.js"]
