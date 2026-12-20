FROM golang:1.25-alpine@sha256:1ae0735f00daffa3aaf1363a5184c0d2dc55c78e3db4ec70241cdac97bf84b59 AS build
WORKDIR /src
COPY go.mod go.sum main.go ./
RUN go mod download && go mod verify && CGO_ENABLED=0 go build -mod=readonly -trimpath -o /oracle .
FROM scratch
COPY --from=build /oracle /oracle
USER 65532:65532
ENTRYPOINT ["/oracle"]
