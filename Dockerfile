FROM eclipse-temurin:17-jdk AS build
WORKDIR /app
COPY src ./src
RUN mkdir -p out && javac -encoding UTF-8 -d out src/wr/Server.java

FROM eclipse-temurin:17-jre
WORKDIR /app
COPY --from=build /app/out ./out
ENV DATA_DIR=/data
RUN mkdir -p /data
EXPOSE 8080
CMD ["java", "-cp", "/app/out", "wr.Server"]
