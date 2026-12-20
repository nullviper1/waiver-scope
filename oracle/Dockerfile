FROM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS build
WORKDIR /src
COPY go.mod go.sum main.go ./
RUN go mod download && go mod verify && CGO_ENABLED=0 go build -mod=readonly -trimpath -o /oracle .
FROM scratch
COPY --from=build /oracle /oracle
USER 65532:65532
ENTRYPOINT ["/oracle"]
