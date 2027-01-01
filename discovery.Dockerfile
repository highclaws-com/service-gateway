FROM node:24.24.0-trixie-slim

WORKDIR /app
RUN npm install --no-audit --no-fund dockerode@5.0.1 axios@1.20.0
COPY discovery.js .

CMD ["node", "discovery.js"]
