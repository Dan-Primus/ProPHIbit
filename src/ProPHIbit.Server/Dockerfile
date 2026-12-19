# Presidio's images come from compose.yaml, so the About page describes the same ones that run.
ARG ANALYZER_IMAGE=mcr.microsoft.com/presidio-analyzer:latest
ARG ANONYMIZER_IMAGE=mcr.microsoft.com/presidio-anonymizer:latest
ARG IMAGE_REDACTOR_IMAGE=mcr.microsoft.com/presidio-image-redactor:latest

FROM mcr.microsoft.com/dotnet/sdk:10.0 AS build
WORKDIR /src
COPY ProPHIbit.Server.csproj .
RUN dotnet restore
COPY . .
RUN dotnet publish -c Release -o /app --no-restore

# Only the list of commits leaves this stage, never the repository.
FROM mcr.microsoft.com/dotnet/sdk:10.0 AS commits
COPY --from=history . /history
RUN git --git-dir=/history log --max-count=500 --format='%x1e%h%x1f%cI%x1f%s%x1f%b' > /commits.txt

FROM ${ANALYZER_IMAGE} AS analyzer
COPY build/packages.py /tmp/
RUN python /tmp/packages.py > /tmp/packages.json

FROM ${ANONYMIZER_IMAGE} AS anonymizer
COPY build/packages.py /tmp/
RUN python /tmp/packages.py > /tmp/packages.json

FROM ${IMAGE_REDACTOR_IMAGE} AS image-redactor
COPY build/packages.py /tmp/
RUN python /tmp/packages.py > /tmp/packages.json

FROM mcr.microsoft.com/dotnet/aspnet:10.0
WORKDIR /app
COPY --from=build /app .
COPY --from=commits /commits.txt about/
COPY --from=analyzer /tmp/packages.json about/analyzer.json
COPY --from=anonymizer /tmp/packages.json about/anonymizer.json
COPY --from=image-redactor /tmp/packages.json about/image-redactor.json
USER $APP_UID
EXPOSE 8080
ENTRYPOINT ["dotnet", "ProPHIbit.Server.dll"]
