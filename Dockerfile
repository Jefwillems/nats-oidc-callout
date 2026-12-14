FROM --platform=$BUILDPLATFORM mcr.microsoft.com/dotnet/sdk:10.0-noble@sha256:aff8e56307cc2389d1b07d60a2d9512402361d445be6e24630e1edf89ae50bcd AS build
ARG TARGETARCH
WORKDIR /src

COPY src/EntraAuthCallout/EntraAuthCallout.csproj ./
RUN dotnet restore EntraAuthCallout.csproj --arch $TARGETARCH

COPY src/EntraAuthCallout/ ./
RUN dotnet publish EntraAuthCallout.csproj \
    --configuration Release \
    --arch $TARGETARCH \
    --no-restore \
    --self-contained false \
    --output /out \
    -p:UseAppHost=false \
    -p:DebugType=None \
    -p:DebugSymbols=false \
    && find /out -type f -exec chmod 0444 {} + \
    && find /out -type d -exec chmod 0555 {} +

FROM mcr.microsoft.com/dotnet/runtime:10.0.16-noble-chiseled@sha256:d48976a2bf145ee021de64e30f7db1a5d5a066f696382b0d35bf79f57e3b8485 AS final
WORKDIR /app
ENV DOTNET_EnableDiagnostics=0 \
    DOTNET_SYSTEM_GLOBALIZATION_INVARIANT=true

    
COPY --from=build --chown=0:0 /out/ ./
USER $APP_UID
ENTRYPOINT ["dotnet", "EntraAuthCallout.dll"]
