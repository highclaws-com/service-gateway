FROM node:20-slim

WORKDIR /app
RUN npm install --no-audit --no-fund dockerode axios

CMD ["node", "discovery.js"]
