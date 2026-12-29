# syntax=docker/dockerfile:1@sha256:572cebbc2b15e6f84c077742952674889cb63cd5e9b80abdffcbe587b6f19183
FROM maven:3.10.3-eclipse-temurin-21-alpine@sha256:b89cbcae2f19f63762f2d10964c2e3d87000ad8532ff04c4cebc19ef0d115f2e AS build
# Maintain Java 21 while using the supported Maven patch line and exact Alpine base.
RUN apk upgrade --no-cache && mkdir -p /build-inputs \
    && mvn -B -Dstyle.color=never --version > /build-inputs/maven-version.txt \
    && cat /build-inputs/maven-version.txt && java -version
WORKDIR /app
COPY pom.xml maven-realm.awk ./
COPY src ./src
# A build-only, unshared local repository lets the same stage inventory the
# Maven plugins and resolved build inputs; never copy it into the runtime.
RUN --mount=type=secret,id=maven_settings \
    set -eu -o pipefail; set --; \
    if [ -f /run/secrets/maven_settings ]; then set -- -C -s /run/secrets/maven_settings; fi; \
    mvn "$@" -B -X -Dstyle.color=never -ntp -Dmaven.repo.local=/build-inputs/m2 -Dmaven.wagon.http.retryHandler.count=3 -Daether.connector.http.retryHandler.count=3 -Dmaven.test.skip=true package 2>&1 | awk -f maven-realm.awk | LC_ALL=C sort -u > /build-inputs/maven-package-realm.txt \
    && test -s /build-inputs/maven-package-realm.txt

FROM eclipse-temurin:25-jre-alpine@sha256:69c2a26e9894016e274c880fa542956d005b3755f84db765145185e87405bd89 AS runtime-system
WORKDIR /app
# The application starts Java directly and uses its default or explicit truststore.
# The unused upstream dynamic-CA entrypoint is the only consumer of this P11 group.
# Use the same signed indexes for the upgrade and curl, without shipping the cache.
RUN --mount=type=tmpfs,target=/var/cache/apk \
    apk update \
    && apk upgrade \
    && apk add curl \
    && apk del p11-kit-trust p11-kit \
    && test ! -e /usr/lib/libp11-kit.so.0 \
    && rm /__cacert_entrypoint.sh
FROM runtime-system AS runtime
COPY --from=build /app/target/*.jar app.jar
COPY --from=build /app/target/classes/META-INF/sbom/application.cdx.json runtime-bom.json
RUN addgroup -S -g 10001 app && adduser -D -H -u 10001 -G app app \
    && mkdir -p /app/media && chown app:app /app /app/media
USER 10001:10001
EXPOSE 9090
ARG VCS_REF=development
LABEL org.opencontainers.image.revision=$VCS_REF
ENTRYPOINT ["java", "-jar", "/app/app.jar"]
