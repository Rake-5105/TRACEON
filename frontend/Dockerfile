FROM node:26.15.0-alpine
WORKDIR /workspace
COPY package.json package-lock.json .node-version ./
RUN chown node:node /workspace
USER node
RUN test "$(node -p 'process.versions.node')" = "$(cat .node-version)" && npm ci --engine-strict
COPY index.html vite.config.ts tsconfig.json tsconfig.app.json tsconfig.node.json eslint.config.js ./
COPY src ./src
EXPOSE 5173
CMD ["npm", "run", "dev", "--", "--host", "0.0.0.0"]
