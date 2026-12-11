# Client SDK end-to-end tests

The suite runs the current distribution SDK and the released SDK 16.1.4 in separate JDK 11 processes. Each SDK reads the configuration of a disposable realm through the SOAP address returned by the Naming Service. A second run for each SDK rejects that exact read after validating the session. Both runs verify on the server that the SDK session is invalid after logout.

## Prepare the artifacts

Use the WAR and distribution ZIP from the same Ubuntu/JDK 11 build. The JAX-RPC RI baseline is OpenAM revision `895547258debc5e09851d7f7d555e7bf7c6256f3` from [Build 48723725100](https://github.com/OpenIdentityPlatform/OpenAM/actions/runs/48723725100/artifacts/16491904003). Extract the artifact with its directory structure intact. Use a fresh working directory for the released SDK and the prepared files. Run these commands from the OpenAM checkout root with JDK 11, Maven, Python 3, and jq available.

```sh
export OPENAM_BUILD_DIR=/absolute/path/to/ubuntu-latest-11
export CLIENTSDK_ARTIFACTS=$(mktemp -d)
(
  cd "$CLIENTSDK_ARTIFACTS"
  mvn -B org.apache.maven.plugins:maven-dependency-plugin:3.8.1:copy \
    -Dartifact=org.openidentityplatform.openam:openam-clientsdk:16.1.4:jar \
    -DoutputDirectory="$CLIENTSDK_ARTIFACTS/released"
  mvn -B org.apache.maven.plugins:maven-dependency-plugin:3.8.1:copy \
    -Dartifact=jakarta.servlet:jakarta.servlet-api:6.0.0:jar \
    -DoutputDirectory="$CLIENTSDK_ARTIFACTS/support"
)
python3 e2e/clientsdk/prepare-artifacts.py prepare \
  "$OPENAM_BUILD_DIR" "$CLIENTSDK_ARTIFACTS/released" "$CLIENTSDK_ARTIFACTS/prepared" \
  > "$CLIENTSDK_ARTIFACTS/artifacts.json"

export CLIENTSDK_CURRENT_JAR=$(jq -er .currentJar "$CLIENTSDK_ARTIFACTS/artifacts.json")
export CLIENTSDK_CURRENT_SHA256=$(jq -er .current.sha256 "$CLIENTSDK_ARTIFACTS/artifacts.json")
export CLIENTSDK_RELEASED_JAR=$(jq -er .releasedJar "$CLIENTSDK_ARTIFACTS/artifacts.json")
export CLIENTSDK_SERVLET_API_JAR="$CLIENTSDK_ARTIFACTS/support/jakarta.servlet-api-6.0.0.jar"
export OPENAM_WAR_REVISION=895547258debc5e09851d7f7d555e7bf7c6256f3
export OPENAM_TEST_REVISION=$(git rev-parse HEAD)
```

`CLIENTSDK_CURRENT_JAR` points to the `openam/ClientSDK-<version>.jar` from the distribution ZIP. `CLIENTSDK_RELEASED_JAR` points to `openam-clientsdk-16.1.4.jar` from Maven Central. The SDK signatures reference Jakarta Servlet API, so both clients also use the JDK 11-compatible Servlet API JAR. Artifact preparation checks that the standalone WAR and extracted current SDK match their entries in the ZIP. Before starting a JVM, the suite checks the current SDK against `CLIENTSDK_CURRENT_SHA256` from preparation and requires the two SDK JARs to have different SHA-256 digests.

## Start a single OpenAM container

Use a disposable local OpenAM instance over HTTP. The JVM uses a loopback HTTP proxy and retains the OpenAM server address advertised by Naming. Resolve `openam.example.org` to `127.0.0.1` on your host and keep port 8080 free. The bind mounts install the selected WAR and configurator into the OpenAM Docker image. Set the test administrator credentials to the ones you use during configuration. The SDK also uses these credentials for its application login when it initializes the configuration client.

```sh
export OPENAM_BASE_URL=http://openam.example.org:8080/openam
export OPENAM_ROOT_SUFFIX=dc=openam,dc=openidentityplatform,dc=org
export OPENAM_ADMIN_USER=amadmin
export OPENAM_ADMIN_PASS=ampassword

war="$OPENAM_BUILD_DIR/openam-server/target/OpenAM-16.2.0-SNAPSHOT.war"
mkdir "$CLIENTSDK_ARTIFACTS/configurator"
unzip -q "$OPENAM_BUILD_DIR/openam-distribution/openam-distribution-ssoconfiguratortools/target/"*.zip \
  -d "$CLIENTSDK_ARTIFACTS/configurator"
docker run -d --name openam-clientsdk-baseline --hostname openam.example.org --memory=2g \
  -p 127.0.0.1:8080:8080 \
  --mount "type=bind,source=$war,target=/usr/local/tomcat/webapps/openam.war,readonly" \
  --mount "type=bind,source=$CLIENTSDK_ARTIFACTS/configurator,target=/tmp/clientsdk-configurator,readonly" \
  openidentityplatform/openam:latest
```

Wait for `curl -fsS "$OPENAM_BASE_URL/isAlive.jsp"` to succeed, then run the configurator. The same container hosts the OpenAM server and the embedded OpenDJ stores.

```sh
docker exec -i openam-clientsdk-baseline sh -c '
  umask 077
  cat > /tmp/clientsdk-install.properties
  java -jar /tmp/clientsdk-configurator/openam-configurator-tool*.jar \
    --file /tmp/clientsdk-install.properties
  result=$?
  rm -f /tmp/clientsdk-install.properties
  exit "$result"
' <<CONFIG
ACCEPT_LICENSES=true
SERVER_URL=http://openam.example.org:8080
DEPLOYMENT_URI=/openam
BASE_DIR=/usr/openam/config
locale=en_US
PLATFORM_LOCALE=en_US
ADMIN_PWD=$OPENAM_ADMIN_PASS
AMLDAPUSERPASSWD=password
COOKIE_DOMAIN=example.org
DATA_STORE=embedded
DIRECTORY_SSL=SIMPLE
DIRECTORY_SERVER=openam.example.org
DIRECTORY_PORT=50389
DIRECTORY_ADMIN_PORT=4444
DIRECTORY_JMX_PORT=1689
ROOT_SUFFIX=$OPENAM_ROOT_SUFFIX
DS_DIRMGRDN=cn=Directory Manager
DS_DIRMGRPASSWD=password
CONFIG

deployed=$(docker exec openam-clientsdk-baseline sh -c \
  'sha256sum "$CATALINA_HOME/webapps/$OPENAM_PATH.war"')
export OPENAM_DEPLOYED_WAR_SHA256=$(printf '%s\n' "$deployed" | cut -d ' ' -f 1)
test "$OPENAM_DEPLOYED_WAR_SHA256" = "$(jq -er .warSha256 "$CLIENTSDK_ARTIFACTS/artifacts.json")"
```

## Run the four cases

Run from `e2e/` with JDK 11 in `JAVA_HOME` or on `PATH`. Install `@playwright/test` if the checkout has no npm dependencies.

```sh
cd e2e
npm install --no-save @playwright/test
npx playwright test clientsdk --reporter=list
```

The report shows the SDK version and SHA-256, WAR revision and SHA-256, test revision, topology, HTTP metadata, and the outcome of each check. When finished, use `docker rm -f openam-clientsdk-baseline` to remove the disposable instance.
