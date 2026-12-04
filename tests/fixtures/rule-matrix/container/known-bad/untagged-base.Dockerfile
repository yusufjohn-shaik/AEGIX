FROM alpine
USER app
HEALTHCHECK CMD wget -qO- http://localhost:8080/health || exit 1
