FROM eclipse-temurin:25-jdk-jammy AS build
WORKDIR /workspace

COPY mvnw .
COPY .mvn .mvn
COPY pom.xml .
COPY config config
COPY src src

RUN chmod +x mvnw && ./mvnw -B -DskipTests package

FROM eclipse-temurin:25-jre-jammy AS runtime
WORKDIR /app

RUN groupadd --system guardurl && useradd --system --gid guardurl guardurl

COPY --from=build /workspace/target/*.jar /app/control-plane.jar
RUN chown -R guardurl:guardurl /app

USER guardurl

ENV CONTROL_PLANE_HOST=0.0.0.0
ENV CONTROL_PLANE_PORT=8085

EXPOSE 8085

ENTRYPOINT ["java", "-XX:MaxRAMPercentage=75.0", "-jar", "/app/control-plane.jar"]
