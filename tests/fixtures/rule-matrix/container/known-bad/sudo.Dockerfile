FROM alpine:3.20.0
RUN sudo apk add curl
USER app
HEALTHCHECK CMD wget -qO- http://localhost:8080/health || exit 1
