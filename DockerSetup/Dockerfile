# build stage
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src

# copy solution + project files first for better restore caching (copied from repository root as build context)
COPY ["IoTTestServices.sln", "./"]
COPY ["IoTTestServices/IoTTestServices.csproj", "IoTTestServices/"]
COPY ["IoTTestServices.Core/IoTTestServices.Core.csproj", "IoTTestServices.Core/"]
COPY ["IoTTestServices.Echo.Udp/IoTTestServices.Echo.Udp.csproj", "IoTTestServices.Echo.Udp/"]
COPY ["IoTTestServices.Echo.Tcp/IoTTestServices.Echo.Tcp.csproj", "IoTTestServices.Echo.Tcp/"]
COPY ["IoTTestServices.Echo.Tls/IoTTestServices.Echo.Tls.csproj", "IoTTestServices.Echo.Tls/"]
COPY ["IoTTestServices.Echo.Dtls/IoTTestServices.Echo.Dtls.csproj", "IoTTestServices.Echo.Dtls/"]
COPY ["IoTTestServices.Mirror.Http/IoTTestServices.Mirror.Http.csproj", "IoTTestServices.Mirror.Http/"]
COPY ["IoTTestServices.Mirror.Https/IoTTestServices.Mirror.Https.csproj", "IoTTestServices.Mirror.Https/"]
RUN dotnet restore "IoTTestServices/IoTTestServices.csproj"

# copy the remainder of the source tree and publish the web app
COPY [".", "./"]
RUN dotnet publish "IoTTestServices/IoTTestServices.csproj" \
       -c Release \
       -o /app/publish \
       -p:DockerBuild=true

# runtime stage
FROM mcr.microsoft.com/dotnet/aspnet:10.0-noble AS runtime
WORKDIR /app

# Install OpenVPN, OpenSSL and required tools
RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    openvpn \
    openssl \
    iproute2 \
    iputils-ping \
    net-tools \
    curl \
    ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Create necessary directories
RUN mkdir -p /dev/net /var/log && \
    mknod /dev/net/tun c 10 200 || true && \
    chmod 600 /dev/net/tun || true

# bring in the published application
COPY --from=build ["/app/publish", "./"]

# include config files helper and runtime config
COPY ["DockerSetup/appsettings.json", "./appsettings.json"]
# Use example VPN config by default; override via volume or rebuilt image for real credentials
COPY ["DockerSetup/vpn_config.ovpn", "./vpn_config.ovpn"]
# Include self-test scripts
COPY ["DockerSetup/scripts/dtls-selftest.sh", "./scripts/dtls-selftest.sh"]
RUN chmod +x ./scripts/dtls-selftest.sh

# OpenSSL legacy cipher support for constrained IoT devices (BC660K-GL)
# Lowers SECLEVEL from 2 to 1 to allow static-RSA cipher suites
COPY ["DockerSetup/openssl-legacy.cnf", "/etc/ssl/openssl-legacy.cnf"]
ENV OPENSSL_CONF=/etc/ssl/openssl-legacy.cnf

# TLS assets (generated via DockerSetup/scripts/ensure-certs.* prior to build)
# Both RSA and ECC certificates are required for dual-stack TLS support
COPY ["DockerSetup/certs/", "./certs/"]
RUN echo "Validating RSA certificates..." && \
    test -f certs/authority/ca.crt && \
    test -f certs/tls/server.crt && \
    test -f certs/tls/server.key && \
    test -f certs/tls/server.pfx && \
    test -f certs/dtls/server.crt && \
    test -f certs/dtls/server.key && \
    test -f certs/dtls/server.pfx && \
    test -f certs/https/server.crt && \
    test -f certs/https/server.key && \
    test -f certs/https/server.pfx && \
    echo "Validating ECC certificates (ST87M01 compatible)..." && \
    test -f certs/authority/ca-ecc.crt && \
    test -f certs/tls/server-ecc.crt && \
    test -f certs/tls/server-ecc.key && \
    test -f certs/tls/server-ecc.pfx && \
    test -f certs/dtls/server-ecc.crt && \
    test -f certs/dtls/server-ecc.key && \
    test -f certs/dtls/server-ecc.pfx && \
    test -f certs/https/server-ecc.crt && \
    test -f certs/https/server-ecc.key && \
    test -f certs/https/server-ecc.pfx && \
    echo "All certificates validated successfully."

# Expose ports for management API
EXPOSE 8664

# Echo service ports (only accessible via VPN)
EXPOSE 80/tcp
EXPOSE 443/tcp
EXPOSE 5001/udp
EXPOSE 5002/tcp
EXPOSE 5003/tcp
EXPOSE 5004/udp

# Environment configuration
ENV ASPNETCORE_URLS=http://0.0.0.0:8664
ENV DOTNET_ENVIRONMENT=Production

# Application entrypoint - .NET host supervises OpenVPN
ENTRYPOINT ["dotnet", "IoTTestServices.dll"]