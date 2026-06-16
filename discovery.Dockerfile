FROM node:20-slim

WORKDIR /app
RUN npm install dockerode axios

CMD ["node", "discovery.js"]
