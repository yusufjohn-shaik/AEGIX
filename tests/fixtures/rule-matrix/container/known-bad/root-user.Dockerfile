FROM alpine:3.20.0
USER root
HEALTHCHECK CMD wget -qO- http://localhost:8080/health || exit 1
