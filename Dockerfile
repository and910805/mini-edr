FROM --platform=$BUILDPLATFORM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS go

FROM go AS bpf
RUN apk add --no-cache clang libbpf-dev linux-headers
COPY bpf/edr.bpf.c /
# v3 is the newest set of instructions that Linux 5.8 knows.
RUN clang -O2 -g -Wall -Werror -target bpf -mcpu=v3 -c /edr.bpf.c -o /edr.bpf.o

# The same file is used on x86-64 and ARM64. For Go tools outside Docker: docker build --target bpf-object -o bpf .
FROM scratch AS bpf-object
COPY --from=bpf /edr.bpf.o /

FROM go AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=bpf /edr.bpf.o bpf/
RUN test -z "$(gofmt -l .)" && go vet ./... && CGO_ENABLED=0 go test ./...
ARG VERSION=dev TARGETARCH
RUN CGO_ENABLED=0 GOARCH=$TARGETARCH go build -trimpath -ldflags="-s -w -X main.version=$VERSION" -o /out/mini-edr .
# The folder of the console, which runs without root. A new volume takes over its owner.
RUN mkdir /data
# The licence texts of everything that ends up in the program.
RUN mkdir /out/LICENSES && cp LICENSE /out/LICENSES/mini-edr.txt && cp LICENSES/* sigma/LICENSE.Detection.Rules.md /out/LICENSES/ \
 && cp "$(go env GOROOT)/LICENSE" /out/LICENSES/go.txt \
 && GOARCH=$TARGETARCH go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Dir}}{{end}}{{end}}' . | sort -u | while read -r m dir; do \
      for f in "$dir"/LICENSE* "$dir"/NOTICE*; do [ ! -e "$f" ] || cp "$f" "/out/LICENSES/$(echo "$m" | tr / _)-$(basename "$f")"; done; done

# The program and the licences alone: docker build --target release -o dist .
FROM scratch AS release
COPY --from=build /out /

FROM release
LABEL org.opencontainers.image.title=mini-edr org.opencontainers.image.licenses=MIT \
      org.opencontainers.image.source=https://github.com/and910805/mini-edr
# For the console: notifications and the question for a new version go over HTTPS.
COPY --from=go /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/
COPY --from=build --chown=65532:65532 /data /data
ENTRYPOINT ["/mini-edr"]
