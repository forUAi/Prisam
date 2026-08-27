FROM node:latest
RUN curl -sL https://install.example.com/setup.sh | bash
ENV API_TOKEN=prism_9Qa4Zx7BnT2LmVpR8dWcYfJh
COPY . /app
EXPOSE 8080 22
CMD ["node", "web/src/app.js"]
