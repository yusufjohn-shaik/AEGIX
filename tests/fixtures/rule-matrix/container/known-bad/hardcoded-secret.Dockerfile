FROM alpine:3.20.0
ENV API_KEY=super-secret-value
USER app
HEALTHCHECK CMD wget -qO- http://localhost:8080/health || exit 1
