# INTENTIONALLY INSECURE Dockerfile for the scanners (the lab runs without Docker).
FROM node:latest
ENV AWS_SECRET_ACCESS_KEY=q8Lr2vT5nWb9XcK3mZp7Ds1Fg4Hj6Ky0Qa2Ue8Rt
ADD . /app
WORKDIR /app
RUN npm install
EXPOSE 8101
CMD ["node", "app.js"]
