FROM alpine:3.20.0
RUN curl -sSL https://example.com/install.sh | bash
USER app
HEALTHCHECK CMD wget -qO- http://localhost:8080/health || exit 1
