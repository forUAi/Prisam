FROM node:18
RUN apt-get update && apt-get install -y curl
COPY . /app
WORKDIR /app
ENV DB_PASSWORD=Pr0dPassw0rd
RUN npm install
EXPOSE 8080
CMD ["node", "server.js"]
