FROM alpine:3.20.0
ADD app.py /app/app.py
USER app
HEALTHCHECK CMD wget -qO- http://localhost:8080/health || exit 1
