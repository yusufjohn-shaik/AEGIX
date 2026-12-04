FROM debian:12-slim
RUN apt-get update && apt-get install -y curl
USER app
HEALTHCHECK CMD wget -qO- http://localhost:8080/health || exit 1
