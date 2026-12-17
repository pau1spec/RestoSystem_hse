FROM nginx/nginx-unprivileged:alpine

# Custom hardened Nginx config (runs as non-root UID 101 on port 8080)
COPY nginx.conf /etc/nginx/nginx.conf

# Copy only runtime web assets (see .dockerignore)
COPY --chown=101:101 index.html style.css theme-init.js app.js sw.js favicon.svg /usr/share/nginx/html/
COPY --chown=101:101 src/ /usr/share/nginx/html/src/

USER 101
EXPOSE 8080

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3   CMD wget -q -O /dev/null http://127.0.0.1:8080/health || exit 1

CMD ["nginx", "-g", "daemon off;"]
